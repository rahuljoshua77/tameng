package ingest

import (
	"bytes"
	"context"
	"encoding/gob"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/detect"
	"github.com/rahuljoshua77/tameng/internal/soc/enrich"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/incident"
	"github.com/rahuljoshua77/tameng/internal/soc/parse"
	"github.com/rahuljoshua77/tameng/internal/soc/queue"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

const (
	batchSize     = 2000
	keptEvents    = 10_000  // for the evidence of findings
	keptKeys      = 100_000 // to recognise repeated deliveries
	maxDeadPerRun = 2000
	maxHosts      = 5000
	maxLabels     = 500 // of one kind of number, because senders choose them
)

// Pipeline is the way from the queue to the incidents.
type Pipeline struct {
	st      *store.Store
	q       *queue.Queue
	enrich  *enrich.Enricher
	cases   *incident.Manager
	decoder atomic.Pointer[parse.Set]
	rules   atomic.Pointer[detect.Set]
	except  atomic.Pointer[[]detect.Exception]
	every   time.Duration

	// Seen is called with events after they were stored.
	Seen func([]*event.Event)
	// Changed is called after an alert was added to an incident.
	Changed func(context.Context, incident.Change)

	// Only the goroutine that correlates uses these.
	engine      *detect.Engine
	position    int64
	begun, done atomic.Int64 // positions of the last record that was read, and that was processed
	pending     store.Checkpoint
	assets      map[string]int // where they are in pending
	labels      map[string]map[string]bool
	recent      map[string]*event.Event
	ring        []string
	ringAt      int
	keys        map[string]struct{}
	keyRing     []string
	keyAt       int
	dirty       bool
	gaveUp      bool // something was not stored, so the position must not move
	saved       time.Time

	Stats Stats
}

// NewPipeline prepares the way. every is the time between two checkpoints.
func NewPipeline(st *store.Store, q *queue.Queue, x *enrich.Enricher, cases *incident.Manager, set *detect.Set, dec *parse.Set, every time.Duration) *Pipeline {
	p := &Pipeline{st: st, q: q, enrich: x, cases: cases, every: every, engine: detect.NewEngine(set), labels: map[string]map[string]bool{}, recent: map[string]*event.Event{}, ring: make([]string, keptEvents), keys: map[string]struct{}{}, keyRing: make([]string, keptKeys), saved: time.Now()}
	p.rules.Store(set)
	p.decoder.Store(dec)
	p.clear()
	return p
}

func (p *Pipeline) clear() {
	p.pending = store.Checkpoint{Counters: map[store.Counter]int64{}, Sources: map[string]*store.SourceDelta{}}
	p.assets = map[string]int{}
	p.dirty = false
}

// Rules replaces the rules. What they have learned so far stays.
func (p *Pipeline) Rules(set *detect.Set) { p.rules.Store(set) }

// Set returns the rules in use.
func (p *Pipeline) Set() *detect.Set { return p.rules.Load() }

// Decoders replaces the decoders of the operators.
func (p *Pipeline) Decoders(d *parse.Set) { p.decoder.Store(d) }

// Decoder returns the decoders in use.
func (p *Pipeline) Decoder() *parse.Set { return p.decoder.Load() }

// Except replaces the exceptions.
func (p *Pipeline) Except(l []detect.Exception) { p.except.Store(&l) }

type memory struct {
	Engine []byte
	Keys   []string
}

// Resume loads the state of the last checkpoint. It returns the position from
// which the queue has to be read.
func Resume(ctx context.Context, st *store.Store) (position int64, state []byte, err error) {
	return st.LastCheckpoint(ctx)
}

// Load gives the pipeline the state that Resume has returned.
func (p *Pipeline) Load(position int64, state []byte) error {
	p.position = position
	if len(state) == 0 {
		return nil
	}
	var m memory
	if err := gob.NewDecoder(bytes.NewReader(state)).Decode(&m); err != nil {
		return fmt.Errorf("the memory of the rules cannot be read: %w", err)
	}
	for _, k := range m.Keys {
		p.remember(k)
	}
	return p.engine.Restore(m.Engine)
}

func (p *Pipeline) remember(k string) {
	if old := p.keyRing[p.keyAt]; old != "" {
		delete(p.keys, old)
	}
	p.keyRing[p.keyAt], p.keys[k] = k, struct{}{}
	p.keyAt = (p.keyAt + 1) % len(p.keyRing)
}

type item struct {
	rec          Record
	e            *event.Event
	hits         detect.Hits
	err          error
	next         int64
	lag          time.Duration // between what happened and its arrival
	timed, again bool
}

type batch struct {
	set   *detect.Set
	items []item
}

// Run processes the queue until the context ends, and stores a last checkpoint.
func (p *Pipeline) Run(ctx context.Context) error {
	ready := make(chan batch, 2)
	readErr := make(chan error, 1)
	go func() {
		defer close(ready)
		for ctx.Err() == nil {
			recs, err := p.q.Read(batchSize, 200*time.Millisecond)
			if err != nil && len(recs) == 0 {
				if !errors.Is(err, queue.ErrClosed) {
					readErr <- err
				}
				return
			}
			b := batch{set: p.rules.Load()}
			if len(recs) > 0 {
				p.begun.Store(recs[len(recs)-1].Next)
				b.items = p.prepare(b.set, recs)
			}
			ready <- b // also empty ones, so that checkpoints are made
		}
	}()
	for b := range ready {
		// What has not begun when the server stops stays in the queue. During a
		// flood it could take longer than the system waits before it kills us.
		if !p.gaveUp && ctx.Err() == nil {
			p.advance(ctx, b)
			p.done.Store(p.position)
		}
	}
	if p.gaveUp {
		return errors.New("the last records could not be stored; they are processed again after the next start")
	}
	// The context has ended, but the work that was begun has to be stored.
	end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	err := p.checkpoint(end)
	select {
	case e := <-readErr:
		return errors.Join(e, err)
	default:
		return err
	}
}

// Busy reports whether records were taken from the queue and are not processed
// yet. Together with an empty queue it means that everything is done.
func (p *Pipeline) Busy() bool { return p.begun.Load() > p.done.Load() }

// prepare does everything that needs no memory, on all processors.
func (p *Pipeline) prepare(set *detect.Set, recs []queue.Record) []item {
	items := make([]item, len(recs))
	dec := p.decoder.Load()
	workers := min(runtime.GOMAXPROCS(0), 1+len(recs)/64)
	var at atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				from := int(at.Add(32)) - 32
				if from >= len(recs) {
					return
				}
				for i := from; i < min(from+32, len(recs)); i++ {
					items[i] = p.one(set, dec, recs[i])
				}
			}
		}()
	}
	wg.Wait()
	return items
}

func (p *Pipeline) one(set *detect.Set, dec *parse.Set, q queue.Record) (it item) {
	it.next = q.Next
	defer func() { // a decoder that fails on one record must not stop all others
		if r := recover(); r != nil {
			it.err, it.e = fmt.Errorf("the decoder failed: %v", r), nil
			p.Stats.Panics.Add(1)
		}
	}()
	if it.rec, it.err = decode(q.Data); it.err != nil {
		return it
	}
	r := &it.rec
	in := parse.Input{Format: r.Format, Data: r.Data, Host: r.Host, File: r.File, Received: r.Received, Live: r.Zone == Live}
	if !in.Live {
		in.Zone, _ = parse.Zone(r.Zone) // the inputs have checked it
	}
	e, err := dec.Decode(in)
	if err != nil {
		it.err = err
		return it
	}
	e.Source, e.Agent = r.Source, r.Agent
	if (e.Log.Service == "health" || e.Log.Service == "vulnerabilities") && e.Log.Product == "tameng" && r.Source != "tameng" {
		e.Log.Service = "" // only the server speaks about its own state, and ranks holes
	}
	if e.Host == "" {
		e.Host = r.Host
	}
	if !e.Time.IsZero() && r.Agent == "" && r.Retried == 0 {
		it.lag, it.timed = r.Received.Sub(e.Time), true
	}
	e.Shift(r.Shift)
	if it.err = e.Finish(r.Received); it.err != nil {
		return it
	}
	key := r.Key
	if key == "" {
		key = strconv.FormatInt(q.Next, 10)
	}
	e.ID = event.Key(e.Time, r.Source+r.Agent, key)
	p.enrich.Do(e)
	it.e, it.hits = e, set.Match(sigma.Look(e))
	e.Redact() // after the rules have seen it, before anybody can store it
	return it
}

// advance correlates and stores a batch.
func (p *Pipeline) advance(ctx context.Context, b batch) {
	if len(b.items) > 0 {
		if b.set != nil {
			p.engine.Use(b.set)
		}
		if x := p.except.Load(); x != nil {
			p.engine.Except(*x)
		}
		events, items := make([]*event.Event, 0, len(b.items)), make([]*item, 0, len(b.items))
		for i := range b.items {
			it := &b.items[i]
			p.position = it.next
			if it.err != nil {
				p.reject(it)
				continue
			}
			if k := it.rec.Key; k != "" {
				k = it.rec.Source + "\x00" + it.rec.Agent + "\x00" + k // two machines may count alike
				if _, again := p.keys[k]; again {
					p.Stats.Repeated.Add(1)
					it.again = true
					continue
				}
				p.remember(k)
			}
			if it.timed {
				p.Stats.clocks.see(it.rec.Source, it.lag, it.rec.Received)
			}
			events, items = append(events, it.e), append(items, it)
		}
		p.dirty = true
		// The events are only read from here on, so they can be stored while the
		// correlations look at them. Alerts wait for both.
		stored := make(chan struct{})
		go func() {
			defer close(stored)
			if len(events) > 0 {
				p.insist(ctx, "the events", func(ctx context.Context) error { return p.st.AddEvents(ctx, events) })
			}
		}()
		var findings []detect.Finding
		for _, it := range items {
			p.keep(it.e)
			p.count(it)
			findings = append(findings, p.correlate(it)...)
		}
		<-stored
		if p.Seen != nil && len(events) > 0 {
			p.Seen(events)
		}
		p.report(ctx, findings)
		p.Stats.done(b.items)
	}
	if p.dirty && !p.gaveUp && time.Since(p.saved) >= p.every {
		p.insist(ctx, "the checkpoint", p.checkpoint)
	}
	l := p.engine.Load()
	p.Stats.engine.Store(&l)
}

// correlate protects the pipeline from a mistake in the engine. Without that the
// server would end, start again, and meet the same event again.
func (p *Pipeline) correlate(it *item) (out []detect.Finding) {
	defer func() {
		if r := recover(); r != nil {
			p.Stats.Panics.Add(1)
			slog.Error("the correlation of an event failed", "event", it.e.ID, "error", r, "stack", string(debug.Stack()))
		}
	}()
	return p.engine.Advance(it.e, it.hits)
}

// insist repeats something until it works. The queue grows meanwhile and tells
// the senders to wait when it is full, so nothing is lost while a disk is full
// or a volume is gone.
func (p *Pipeline) insist(ctx context.Context, what string, f func(context.Context) error) {
	for wait := 100 * time.Millisecond; ; wait = min(wait*2, 15*time.Second) {
		// What has been taken from the queue is finished also during a shutdown.
		one, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		err := f(one)
		cancel()
		if err == nil {
			p.Stats.storeError.Store(nil)
			return
		}
		msg := fmt.Sprintf("%s could not be stored: %v", what, err)
		p.Stats.storeError.Store(&msg)
		p.Stats.StoreFailures.Add(1)
		slog.Error("storing failed, trying again", "what", what, "error", err)
		select {
		case <-ctx.Done():
			p.gaveUp = true
			return
		case <-time.After(wait):
		}
	}
}

func (p *Pipeline) reject(it *item) {
	p.Stats.Failed.Add(1)
	r := &it.rec
	if len(p.pending.Dead) < maxDeadPerRun {
		p.pending.Dead = append(p.pending.Dead, store.DeadLetter{At: r.Received, Source: r.Source, Agent: r.Agent, Format: r.Format, Host: r.Host, Reason: event.Clip(it.err.Error(), 300), Data: event.Mask(event.Clip(r.Data, 64<<10)), Retried: r.Retried})
	}
	d := p.source(r)
	d.Failures++
	p.pending.Counters[store.Counter{Name: "failed", Label: r.Source, Minute: r.Received.Unix() / 60 * 60}]++
}

func (p *Pipeline) source(r *Record) *store.SourceDelta {
	d := p.pending.Sources[r.Source]
	if d == nil {
		d = &store.SourceDelta{Agent: r.Agent, First: r.Received, Last: r.Received}
		p.pending.Sources[r.Source] = d
	}
	if r.Received.After(d.Last) {
		d.Last = r.Received
	}
	d.Bytes += int64(len(r.Data))
	return d
}

func (p *Pipeline) keep(e *event.Event) {
	if old := p.ring[p.ringAt]; old != "" {
		delete(p.recent, old)
	}
	p.ring[p.ringAt], p.recent[e.ID] = e.ID, e
	p.ringAt = (p.ringAt + 1) % len(p.ring)
}

// count prepares the numbers of the dashboard.
func (p *Pipeline) count(it *item) {
	e := it.e
	p.source(&it.rec).Events++
	minute := e.Time.Unix() / 60 * 60
	add := func(name, label string) {
		if label == "" {
			return
		}
		label = event.Clip(label, 80)
		known := p.labels[name]
		if known == nil {
			known = map[string]bool{}
			p.labels[name] = known
		}
		if !known[label] {
			if len(known) >= maxLabels {
				label = "(others)"
			}
			known[label] = true
		}
		p.pending.Counters[store.Counter{Name: name, Label: label, Minute: minute}]++
	}
	add("events", e.Category)
	add("dataset", e.Dataset)
	add("source", it.rec.Source)
	add("country", e.Fields["source.geo.country_iso_code"])
	add("intel", e.Fields["threat.indicator.provider"])
	switch e.Category {
	case event.Authentication:
		if e.Action == "login" {
			add("login", e.Outcome)
		}
	case event.Network:
		add("network", e.Outcome)
	case event.Web:
		if s := e.Fields["http.response.status_code"]; len(s) == 3 {
			add("http", s[:1]+"xx")
		}
		add("web_attack", e.Fields["web.attack.method"])
	}
	if e.Host != "" && len(p.pending.Assets) < maxHosts {
		if i, ok := p.assets[e.Host]; !ok {
			p.assets[e.Host] = len(p.pending.Assets)
			p.pending.Assets = append(p.pending.Assets, store.SeenAsset{Name: e.Host, Agent: owner(it.rec, e.Host), OS: osOf(e), Last: e.Time})
		} else if a := &p.pending.Assets[i]; e.Time.After(a.Last) {
			a.Last = e.Time
		}
	}
}

// owner returns the agent that runs on the machine that a record is about. An
// agent may also deliver the logs of other machines, which stay what they are.
func owner(r Record, host string) string {
	if r.Agent != "" && strings.EqualFold(r.Source, "agent:"+host) {
		return r.Agent
	}
	return ""
}

func osOf(e *event.Event) string {
	switch e.Log.Product {
	case "linux", "windows", "macos":
		return e.Log.Product
	}
	return ""
}

func (p *Pipeline) report(ctx context.Context, findings []detect.Finding) {
	whole := context.WithoutCancel(ctx) // a finding is stored with its evidence also during a shutdown
	for _, f := range findings {
		var evidence []*event.Event
		for _, id := range f.Events {
			if e := p.recent[id]; e != nil {
				evidence = append(evidence, e)
			} else if f.New {
				e, err := p.st.Event(whole, id)
				if err == nil {
					evidence = append(evidence, e)
				} else if !errors.Is(err, store.ErrNotFound) {
					slog.Warn("an event of a finding could not be read", "error", err)
				}
			}
		}
		if f.New {
			p.Stats.Alerts.Add(1)
			p.pending.Counters[store.Counter{Name: "alerts", Label: f.Rule.Level.String(), Minute: f.Last.Unix() / 60 * 60}]++
		}
		var c incident.Change
		p.insist(ctx, "an alert", func(ctx context.Context) (err error) {
			c, err = p.cases.Take(ctx, f, evidence)
			return err
		})
		if p.Changed != nil && c.Incident.ID != 0 { // also when it goes on: a block may have ended meanwhile
			p.Changed(whole, c)
		}
	}
}

func (p *Pipeline) checkpoint(ctx context.Context) error {
	if !p.dirty {
		return nil
	}
	p.report(ctx, p.engine.Flush())
	if p.gaveUp {
		return errors.New("an alert could not be stored")
	}
	state, err := p.engine.Save()
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(p.keys))
	for i := range p.keyRing {
		if k := p.keyRing[(p.keyAt+i)%len(p.keyRing)]; k != "" {
			keys = append(keys, k)
		}
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(memory{state, keys}); err != nil {
		return err
	}
	p.pending.Position, p.pending.State = p.position, buf.Bytes()
	if err := p.st.Commit(ctx, p.pending); err != nil {
		return err
	}
	p.Stats.checkpoint.Store(time.Now().UnixMilli())
	p.Stats.stateSize.Store(int64(buf.Len()))
	p.clear()
	p.saved = time.Now()
	if p.q.Releases(p.position) {
		if err := p.st.Sync(); err != nil {
			return err // the records stay, and the next checkpoint tries again
		}
	}
	return p.q.Release(p.position)
}

// Unenriched counts the events that could not be enriched.
func (p *Pipeline) Unenriched() uint64 { return p.enrich.Faults.Load() }
