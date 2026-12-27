package server

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/demo"
	"github.com/rahuljoshua77/tameng/internal/soc/ingest"
)

// Play delivers the logs of an invented company: the last eight hours at once,
// and then what happens from now on. From there on everything is as real as in
// a production system: the same queue, rules, incidents and measures.
func (s *Server) Play(ctx context.Context) {
	now := time.Now()
	attacks := demo.Attacks()
	past := demo.Ordinary(now)
	for i, a := range attacks {
		past = append(past, a.At(now.Add(-time.Duration(len(attacks)-i)*40*time.Minute))...)
	}
	demo.Sort(past)
	put := func(l []demo.Line) {
		recs := make([]ingest.Record, len(l))
		for i, x := range l {
			recs[i] = ingest.Record{Source: "demo", Received: time.Now().UTC(), Format: x.Format, Data: x.Text}
		}
		if err := s.in.Add(recs...); err != nil && ctx.Err() == nil {
			slog.Error("the demonstration has a problem", "error", err)
		}
	}
	// Some visits have begun but not ended yet.
	due := len(past)
	for due > 0 && past[due-1].At.After(now) {
		due--
	}
	future := append(slices.Clone(past[due:]), demo.Ordinary(now.Add(8*time.Hour))...)
	demo.Sort(future)
	for i := 0; i < due; i += 500 {
		put(past[i:min(i+500, due)])
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	next := now.Add(time.Minute)
	for n := 0; ; {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		i := 0
		for i < len(future) && !future[i].At.After(now) {
			i++
		}
		if i > 0 {
			put(future[:i])
			future = future[i:]
		}
		if len(future) == 0 {
			future = demo.Ordinary(now.Add(8 * time.Hour))
		}
		if now.After(next) {
			put(attacks[n%len(attacks)].At(now))
			n++
			next = now.Add(3 * time.Minute)
		}
	}
}
