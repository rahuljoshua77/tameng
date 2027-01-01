// Package enrich adds to an event what can be known without other events: which
// attack an HTTP request contains, what threat intelligence says about the
// addresses in it, and in which country an address is.
package enrich

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/intel"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// Enricher is used by many goroutines at once.
type Enricher struct {
	known  *inspect.RuleSet
	Intel  func() *intel.Index // may be nil
	Geo    atomic.Pointer[Geo]
	Faults atomic.Uint64
}

// New prepares the inspection of requests.
func New() *Enricher { return &Enricher{known: inspect.Compile(inspect.BuiltIn())} }

// Do adds fields to an event. A fault in it costs the additions, never the
// event.
func (x *Enricher) Do(e *event.Event) {
	defer func() {
		if r := recover(); r != nil {
			if x.Faults.Add(1) == 1 {
				slog.Error("an event could not be enriched", "error", fmt.Sprint(r), "dataset", e.Dataset)
			}
		}
	}()
	if e.Fields["url.original"] != "" && e.Fields["web.attack.method"] == "" {
		x.web(e)
	}
	x.intel(e)
	if g := x.Geo.Load(); g != nil {
		for _, side := range []string{"source", "destination"} {
			if ip := e.Fields[side+".ip"]; ip != "" && e.Fields[side+".geo.country_iso_code"] == "" {
				e.Set(side+".geo.country_iso_code", g.Country(ip))
			}
		}
	}
}

const sure = .6 // below this a pattern is only a hint, which needs the context that a log does not have

// web runs the request rules of the gateway on a line of an access log. Only
// the address, the referrer and the program are known, never the body.
func (x *Enricher) web(e *event.Event) {
	raw := e.Fields["url.original"]
	u, err := url.ParseRequestURI(raw)
	if err != nil { // spelled so that nothing accepts it, which is why it is looked at as text
		path, query, _ := strings.Cut(raw, "?")
		u = &url.URL{Path: "/", RawPath: path, RawQuery: query}
	}
	r := &http.Request{Method: strings.ToUpper(e.Fields["http.request.method"]), URL: u, Host: e.Fields["url.domain"], RequestURI: raw, Header: http.Header{}, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}
	if r.Method == "" {
		r.Method = http.MethodGet
	}
	if v := e.Fields["user_agent.original"]; v != "" {
		r.Header.Set("User-Agent", v)
	}
	if v := e.Fields["http.request.referrer"]; v != "" {
		r.Header.Set("Referer", v)
	}
	q := inspect.Parse(r, nil, false)
	sigs := append(inspect.Signatures(q), x.known.Attacks(q)...)
	for _, s := range inspect.Protocol(q, inspect.Options{}) {
		// Whether a header is missing cannot be seen in a log.
		if s.Method == "scanner-tooling" && strings.Contains(strings.ToLower(s.Where), "user-agent") || strings.HasPrefix(s.Where, "path") {
			sigs = append(sigs, s)
		}
	}
	var best core.Signal
	n := 0
	for _, s := range sigs {
		if s.Confidence < sure {
			continue
		}
		n++
		if s.Confidence > best.Confidence {
			best = s
		}
	}
	if n == 0 {
		return
	}
	e.Set("web.attack.method", best.Method)
	e.Set("web.attack.rule", best.Rule)
	e.Set("web.attack.confidence", strconv.FormatFloat(best.Confidence, 'f', 2, 64))
	e.Set("web.attack.evidence", best.Evidence)
	e.Set("web.attack.where", best.Where)
	if m, ok := core.MethodByID(best.Method); ok {
		e.Set("web.attack.name", m.Name)
		e.Set("web.attack.stage", m.Stage)
	}
}

// Matches returns what threat intelligence said about an event.
func Matches(e *event.Event) (out []store.Match) {
	if v := e.Fields["threat.matches"]; v != "" {
		_ = json.Unmarshal([]byte(v), &out) // written below
	}
	return out
}

func (x *Enricher) intel(e *event.Event) {
	if x.Intel == nil {
		return
	}
	i := x.Intel()
	if i.Size() == 0 {
		return
	}
	var all []store.Match
	var fields []string
	add := func(field string, m []store.Match) {
		if len(m) > 0 && len(all) < 10 {
			all = append(all, m...)
			for range m {
				fields = append(fields, field) // where each match was found
			}
		}
	}
	for _, f := range []string{"source.ip", "destination.ip"} {
		if v := e.Fields[f]; v != "" {
			add(f, i.IP(v))
		}
	}
	for _, f := range []string{"dns.question.name", "destination.domain", "tls.client.server_name"} {
		if v := e.Fields[f]; v != "" {
			add(f, i.Domain(v))
		}
	}
	if e.Log.Category == "proxy" { // whom somebody inside has visited, not who has visited us
		if v := e.Fields["url.domain"]; v != "" {
			add("url.domain", i.Domain(v))
			for _, s := range []string{"http://", "https://"} {
				add("url.original", i.URL(s+v+e.Fields["url.original"]))
			}
		}
	}
	for _, f := range []string{"file.hash.sha256", "file.hash.sha1", "file.hash.md5", "process.hash.sha256"} {
		if v := e.Fields[f]; v != "" {
			add(f, i.Hash(v))
		}
	}
	if len(all) == 0 {
		return
	}
	best, at := all[0], 0
	feeds := map[string]bool{}
	for n, m := range all {
		feeds[m.Feed] = true
		if m.Confidence > best.Confidence {
			best, at = m, n
		}
	}
	e.Set("threat.indicator.value", best.Value)
	e.Set("threat.indicator.type", best.Type)
	e.Set("threat.indicator.confidence", strconv.Itoa(best.Confidence))
	e.Set("threat.indicator.provider", best.Feed)
	e.Set("threat.indicator.description", best.About)
	e.Set("threat.indicator.field", fields[at])
	e.Set("threat.indicator.feeds", strconv.Itoa(len(feeds)))
	b, _ := json.Marshal(all)
	e.Set("threat.matches", string(b))
}
