package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/ingest"
	"github.com/rahuljoshua77/tameng/internal/system"
)

// routeStat counts the requests of one route.
type routeStat struct {
	method, path  string
	count, failed atomic.Uint64
	mu            sync.Mutex
	buckets       [len(apiBuckets) + 1]uint64
	sum           float64
}

var apiBuckets = [...]float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}

func (s *routeStat) done(status int, d time.Duration) {
	s.count.Add(1)
	if status >= 500 {
		s.failed.Add(1)
	}
	b, x := 0, d.Seconds()
	for b < len(apiBuckets) && x > apiBuckets[b] {
		b++
	}
	s.mu.Lock()
	s.buckets[b]++
	s.sum += x
	s.mu.Unlock()
}

// RouteStat is what the page about the system shows about a route.
type RouteStat struct {
	Route  string  `json:"route"`
	Count  uint64  `json:"count"`
	Failed uint64  `json:"failed"`
	Mean   float64 `json:"mean_ms"`
	P95    float64 `json:"p95_ms"`
}

// Routes returns the figures of all routes that were used.
func (a *API) Routes() []RouteStat {
	out := []RouteStat{}
	for _, s := range a.stats {
		n := s.count.Load()
		if n == 0 || strings.HasSuffix(s.path, "/live") {
			continue
		}
		s.mu.Lock()
		have, at := uint64(0), len(apiBuckets)
		for i, b := range s.buckets {
			if have += b; float64(have) >= .95*float64(n) {
				at = i
				break
			}
		}
		x := RouteStat{Route: s.method + " " + s.path, Count: n, Failed: s.failed.Load(), Mean: s.sum / float64(n) * 1000}
		s.mu.Unlock()
		if x.P95 = apiBuckets[min(at, len(apiBuckets)-1)] * 1000; at >= len(apiBuckets) {
			x.P95 *= 2 // beyond the last limit
		}
		out = append(out, x)
	}
	return out
}

func (a *API) metrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	s := a.Pipe.Stats.Snapshot()
	q := a.Queue.State()
	p := func(name, kind, help string, lines ...string) {
		fmt.Fprintf(w, "# HELP tameng_%s %s\n# TYPE tameng_%s %s\n", name, help, name, kind)
		for _, l := range lines {
			fmt.Fprintf(w, "tameng_%s%s\n", name, l)
		}
	}
	one := func(v any) string { return fmt.Sprintf(" %v", v) }
	p("records_received_total", "counter", "Records that were accepted into the queue.", one(s.Received))
	p("records_refused_total", "counter", "Records that were refused, because the queue was full or the sender is not allowed.", one(s.Refused))
	p("records_dropped_total", "counter", "Syslog packets that were lost.", one(s.Dropped))
	p("events_processed_total", "counter", "Events that went through all rules.", one(s.Processed))
	p("events_repeated_total", "counter", "Events that were delivered more than once and counted once.", one(s.Repeated))
	p("events_failed_total", "counter", "Records that could not be understood.", one(s.Failed))
	p("alerts_total", "counter", "Alerts since the start.", one(s.Alerts))
	p("decoder_panics_total", "counter", "Failures inside of a decoder.", one(s.Panics))
	p("enrichment_failures_total", "counter", "Events that were stored without threat intelligence, countries and the inspection of requests.", one(a.Pipe.Unenriched()))
	p("store_failures_total", "counter", "Writes to the database that had to be repeated.", one(a.Pipe.Stats.StoreFailures.Load()))
	p("queue_bytes", "gauge", "Bytes that wait in the queue.", one(q.Waiting))
	p("queue_limit_bytes", "gauge", "Bytes that fit into the queue.", one(q.Limit))
	p("queue_corrupted_bytes_total", "counter", "Bytes of the queue that were damaged.", one(q.Corrupted))
	p("engine_groups", "gauge", "Groups that the rules remember.", one(s.Engine.Groups))
	p("engine_entries", "gauge", "Events that correlations remember.", one(s.Engine.Entries))
	p("engine_evicted_total", "counter", "Groups that were forgotten too early for lack of room.", one(s.Engine.Evicted))
	if !s.Checkpoint.IsZero() {
		p("checkpoint_age_seconds", "gauge", "Time since the state was stored.", fmt.Sprintf(" %.1f", time.Since(s.Checkpoint).Seconds()))
	}
	counts, sum := a.Pipe.Stats.Delays()
	lines, total := []string{}, uint64(0)
	for i, n := range counts {
		total += n
		le := "+Inf"
		if i < len(ingest.Buckets) {
			le = fmt.Sprint(ingest.Buckets[i])
		}
		lines = append(lines, fmt.Sprintf("_bucket{le=%q} %d", le, total))
	}
	p("event_delay_seconds", "histogram", "Time from receiving a record to the end of its processing.", append(lines, fmt.Sprintf("_sum %g", sum), fmt.Sprintf("_count %d", total))...)
	lines = nil
	for _, x := range a.stats {
		if x.count.Load() == 0 {
			continue
		}
		x.mu.Lock()
		l := fmt.Sprintf("method=%q,route=%q", x.method, x.path)
		n := uint64(0)
		for i, b := range x.buckets {
			n += b
			le := "+Inf"
			if i < len(apiBuckets) {
				le = fmt.Sprint(apiBuckets[i])
			}
			lines = append(lines, fmt.Sprintf("_bucket{%s,le=%q} %d", l, le, n))
		}
		lines = append(lines, fmt.Sprintf("_sum{%s} %g", l, x.sum), fmt.Sprintf("_count{%s} %d", l, n))
		x.mu.Unlock()
	}
	p("http_request_seconds", "histogram", "Time that requests to the interface took.", lines...)
	p("memory_bytes", "gauge", "Memory that the server has taken from the system.", one(system.Memory()))
	p("cpu_seconds_total", "counter", "Processor time that the server has used.", one(system.CPU()))
	if free, all, ok := system.Disk(a.Store.Dir()); ok {
		p("disk_free_bytes", "gauge", "Free room on the volume with the data.", one(free))
		p("disk_size_bytes", "gauge", "Size of the volume with the data.", one(all))
	}
	a.fleet(r.Context(), p)
	problems := map[string]int{"warning": 0, "critical": 0}
	for _, x := range a.Health.Problems() {
		problems[x.Level]++
	}
	p("problems", "gauge", "Problems of the platform at the moment.", fmt.Sprintf("{level=\"critical\"} %d", problems["critical"]), fmt.Sprintf("{level=\"warning\"} %d", problems["warning"]))
	if levels, _, err := a.Store.IncidentCounts(r.Context()); err == nil {
		lines = nil
		for i, name := range []string{"informational", "low", "medium", "high", "critical"} {
			lines = append(lines, fmt.Sprintf("{severity=%q} %d", name, levels[i]))
		}
		p("open_incidents", "gauge", "Incidents that are not closed.", lines...)
	}
}

// label writes a value the way Prometheus reads it.
func label(v string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(strings.ToValidUTF8(v, "?")) + `"`
}

// fleet tells about everything that delivers something. A number that cannot be
// read is left out, which Prometheus notices.
func (a *API) fleet(ctx context.Context, p func(name, kind, help string, lines ...string)) {
	if l, err := a.Store.Sources(ctx); err == nil {
		var last, quiet []string
		for _, x := range l[:min(len(l), 500)] {
			last = append(last, fmt.Sprintf("{source=%s} %d", label(x.ID), x.LastSeen.Unix()))
			n := 0
			if x.Silent {
				n = 1
			}
			quiet = append(quiet, fmt.Sprintf("{source=%s} %d", label(x.ID), n))
		}
		p("source_last_event_timestamp_seconds", "gauge", "When a source has delivered something for the last time.", last...)
		p("source_silent", "gauge", "1 when a source has been silent for longer than it may.", quiet...)
	}
	if l, err := a.Store.Agents(ctx); err == nil {
		n := map[string]int{"connected": 0, "away": 0, "disabled": 0}
		for _, x := range l {
			switch {
			case x.Disabled:
				n["disabled"]++
			case time.Since(x.LastSeen) > AgentGone:
				n["away"]++
			default:
				n["connected"]++
			}
		}
		p("agents", "gauge", "Machines with an agent.", fmt.Sprintf("{state=\"away\"} %d", n["away"]), fmt.Sprintf("{state=\"connected\"} %d", n["connected"]), fmt.Sprintf("{state=\"disabled\"} %d", n["disabled"]))
	}
	if l, err := a.Store.Feeds(ctx); err == nil {
		var ok, count []string
		for _, x := range l {
			if x.Enabled {
				at := int64(0)
				if !x.LastOK.IsZero() {
					at = x.LastOK.Unix()
				}
				ok = append(ok, fmt.Sprintf("{feed=%s} %d", label(x.Name), at))
				count = append(count, fmt.Sprintf("{feed=%s} %d", label(x.Name), x.Count))
			}
		}
		p("feed_last_success_timestamp_seconds", "gauge", "When a feed was fetched for the last time.", ok...)
		p("feed_indicators", "gauge", "Indicators of a feed.", count...)
	}
}

func noDeadline(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{}) // the limit of the server stays when this is not possible
}

// openapi describes the interface. It is made from the table of routes, so it
// cannot be out of date.
func (c *call) openapi() (any, error) {
	schemas := map[string]any{}
	paths := map[string]map[string]any{}
	for _, rt := range c.a.routes() {
		op := map[string]any{"summary": rt.about, "operationId": operation(rt)}
		var params []any
		for _, seg := range strings.Split(rt.path, "/") {
			if n, ok := strings.CutPrefix(seg, "{"); ok {
				params = append(params, map[string]any{"name": strings.TrimSuffix(n, "}"), "in": "path", "required": true, "schema": map[string]any{"type": "string"}})
			}
		}
		for _, x := range rt.params {
			n, about, _ := strings.Cut(x, ": ")
			params = append(params, map[string]any{"name": n, "in": "query", "description": about, "schema": map[string]any{"type": "string"}})
		}
		if len(params) > 0 {
			op["parameters"] = params
		}
		if rt.in != nil {
			op["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema(reflect.TypeOf(rt.in), schemas)}}}
		}
		ok := map[string]any{"description": "Done"}
		if rt.out != nil {
			ok["content"] = map[string]any{"application/json": map[string]any{"schema": schema(reflect.TypeOf(rt.out), schemas)}}
		}
		op["responses"] = map[string]any{"200": ok, "default": map[string]any{"description": "An error with a code and a message for people"}}
		if rt.need == everybody {
			op["security"] = []any{}
		} else {
			var who []string
			for _, n := range []string{"viewer", "analyst", "responder", "admin", "ingest", "enforcer", "agent"} {
				if rt.need&roleNames[n] != 0 {
					who = append(who, n)
				}
			}
			op["description"] = "Allowed for: " + strings.Join(who, ", ") + "."
		}
		if paths[rt.path] == nil {
			paths[rt.path] = map[string]any{}
		}
		paths[rt.path][strings.ToLower(rt.method)] = op
	}
	return map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]any{"title": "Tameng", "version": c.a.Version, "description": "Interface of the Tameng server. Programs use an API key as bearer token. The dashboard uses a session cookie together with the header X-Tameng."},
		"servers": []any{map[string]any{"url": "/api/v1"}},
		"paths":   paths,
		"components": map[string]any{"schemas": schemas, "securitySchemes": map[string]any{
			"key":     map[string]any{"type": "http", "scheme": "bearer"},
			"session": map[string]any{"type": "apiKey", "in": "cookie", "name": cookieName},
		}},
		"security": []any{map[string]any{"key": []any{}}, map[string]any{"session": []any{}}},
	}, nil
}

func operation(rt route) string {
	return strings.ToLower(rt.method) + strings.NewReplacer("/", "_", "{", "", "}", "", ".", "_", "-", "_").Replace(rt.path)
}

var timeType, rawType = reflect.TypeOf(time.Time{}), reflect.TypeOf(json.RawMessage{})

func schema(t reflect.Type, all map[string]any) map[string]any {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == timeType:
		return map[string]any{"type": "string", "format": "date-time"}
	case t == rawType:
		return map[string]any{}
	}
	switch t.Kind() {
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Float64, reflect.Float32:
		return map[string]any{"type": "number"}
	case reflect.Slice, reflect.Array:
		return map[string]any{"type": "array", "items": schema(t.Elem(), all)}
	case reflect.Map:
		return map[string]any{"type": "object", "additionalProperties": schema(t.Elem(), all)}
	case reflect.Interface:
		return map[string]any{}
	case reflect.Struct:
		name := t.Name()
		if i := strings.IndexByte(name, '['); i > 0 { // List[store.User]
			name = name[:i] + "Of" + name[strings.LastIndexAny(name, "./")+1:len(name)-1]
		}
		name = strings.ToUpper(name[:1]) + name[1:]
		if _, ok := all[name]; !ok {
			props := map[string]any{}
			all[name] = map[string]any{"type": "object", "properties": props} // before the fields, they may refer to it
			fields(t, props, all)
		}
		return map[string]any{"$ref": "#/components/schemas/" + name}
	}
	return map[string]any{"type": "integer"}
}

func fields(t reflect.Type, props, all map[string]any) {
	for i := range t.NumField() {
		f := t.Field(i)
		n, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		switch {
		case f.Anonymous && n == "":
			fields(f.Type, props, all)
		case f.IsExported() && n != "-":
			if n == "" {
				n = f.Name
			}
			props[n] = schema(f.Type, all)
		}
	}
}
