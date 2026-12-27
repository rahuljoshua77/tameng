// Package rules holds the detections that come with Tameng, and runs the tests
// that belong to a rule.
package rules

import (
	"embed"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/detect"
	"github.com/rahuljoshua77/tameng/internal/soc/enrich"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/parse"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
)

//go:embed *.yml
var files embed.FS

// Builtin returns the rules of this version.
func Builtin() ([]*sigma.Rule, error) {
	names, err := files.ReadDir(".")
	if err != nil {
		return nil, err
	}
	var out []*sigma.Rule
	for _, n := range names {
		src, err := files.ReadFile(n.Name())
		if err != nil {
			return nil, err
		}
		rs, err := sigma.Parse(src)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n.Name(), err)
		}
		out = append(out, rs...)
	}
	return out, nil
}

// Result is the outcome of one test of a rule.
type Result struct {
	Rule   string   `json:"rule"`
	Test   string   `json:"test"`
	Want   bool     `json:"want"`
	Got    bool     `json:"got"`
	Reason string   `json:"reason,omitempty"` // of the finding
	Others []string `json:"others,omitempty"` // rules that fired as well
	Error  string   `json:"error,omitempty"`
}

// OK says whether the test went as expected.
func (r Result) OK() bool { return r.Error == "" && r.Want == r.Got }

var (
	reTimes  = regexp.MustCompile(`^@(\d{1,4}) `)
	testTime = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
)

const maxTestEvents = 20_000

// Check runs all tests of a rule. The other rules of the set take part, because
// correlations build on them.
func Check(set *detect.Set, r *sigma.Rule, p *parse.Set, x *enrich.Enricher) []Result {
	out := make([]Result, 0, len(r.Tests))
	for _, t := range r.Tests {
		res := Result{Rule: r.ID, Test: t.Name, Want: t.Fires}
		events, err := Events(t, p, x)
		if err != nil {
			res.Error = err.Error()
			out = append(out, res)
			continue
		}
		others := map[string]bool{}
		en := detect.NewEngine(set)
		see := func(fs []detect.Finding) {
			for _, f := range fs {
				if f.Rule.ID == r.ID {
					res.Got, res.Reason = true, f.Reason
				} else {
					others[f.Rule.ID] = true
				}
			}
		}
		for _, e := range events {
			see(en.Advance(e, set.Match(sigma.Look(e))))
		}
		see(en.Flush())
		res.Others = slices.Sorted(maps.Keys(others))
		out = append(out, res)
	}
	return out
}

// Events turns the records of a test into events. Each one happens a while
// after the one before, whatever date is written in it.
func Events(t sigma.Test, p *parse.Set, x *enrich.Enricher) ([]*event.Event, error) {
	step := time.Second
	if t.Every != "" {
		var err error
		if step, err = time.ParseDuration(t.Every); err != nil {
			return nil, err
		}
	}
	var out []*event.Event
	at := testTime.Add(-step)
	add := func(e *event.Event) error {
		at = at.Add(step)
		e.Time = at
		e.ID = event.Key(at, strconv.Itoa(len(out)))
		if err := e.Finish(at); err != nil {
			return err
		}
		x.Do(e)
		if out = append(out, e); len(out) > maxTestEvents {
			return errors.New("the test has too many events")
		}
		return nil
	}
	n := 0
	for range max(t.Repeat, 1) {
		for _, line := range t.Lines {
			times := 1
			if m := reTimes.FindStringSubmatch(line); m != nil {
				times, _ = strconv.Atoi(m[1])
				line = line[len(m[0]):]
			}
			for range times {
				n++
				e, err := p.Decode(parse.Input{Format: t.Format, Data: strings.ReplaceAll(line, "{n}", strconv.Itoa(n)), Received: testTime, Zone: time.UTC})
				if err != nil {
					return nil, fmt.Errorf("the line %q: %w", line, err)
				}
				if err := add(e); err != nil {
					return nil, err
				}
			}
		}
		for _, m := range t.Events {
			times := 1
			if v := m["@repeat"]; v != "" {
				var err error
				if times, err = strconv.Atoi(v); err != nil || times < 1 {
					return nil, fmt.Errorf("@repeat must be a number, not %q", v)
				}
			}
			usual := step
			if v := m["@every"]; v != "" {
				var err error
				if step, err = time.ParseDuration(v); err != nil {
					return nil, err
				}
			}
			for range times {
				n++
				if err := add(fromMap(m, n)); err != nil {
					return nil, err
				}
			}
			step = usual
		}
	}
	return out, nil
}

func fromMap(m map[string]string, n int) *event.Event {
	e := &event.Event{Dataset: "test", Category: event.Other, Fields: map[string]string{}}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := strings.ReplaceAll(m[k], "{n}", strconv.Itoa(n))
		switch k {
		case "@repeat", "@every":
		case "event.category":
			e.Category = v
		case "event.action":
			e.Action = v
		case "event.outcome":
			e.Outcome = v
		case "event.dataset":
			e.Dataset = v
		case "host.name":
			e.Host = v
		case "message":
			e.Message = v
		case "log.category":
			e.Log.Category = v
		case "log.product":
			e.Log.Product = v
		case "log.service":
			e.Log.Service = v
		default:
			e.Set(k, v)
		}
	}
	return e
}
