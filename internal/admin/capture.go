package admin

import (
	"errors"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"net/http"

	"github.com/rahuljoshua77/tameng/internal/journal"
)

// maxCaptured is how many requests of one incident are shown: the latest ones.
const maxCaptured = 100

type captured struct {
	Time   time.Time   `json:"time"`
	Ref    string      `json:"ref"`
	Route  string      `json:"route"`
	Action string      `json:"action"`
	Status int         `json:"status"`
	Fields [][2]string `json:"fields"`
}

// capture gives what was kept about the requests of one incident: the address,
// the device and the request. It is decrypted only here, for a signed-in
// operator who asks, and every look is written to the log.
func (s *Server) capture(r *http.Request) (any, error) {
	id := r.PathValue("id")
	var from, to string
	for _, in := range s.Brain.List("", 0) {
		if in.ID == id {
			// The day of a file is in the zone of the time it holds, and a log is
			// written a moment after the request.
			from, to = in.First.AddDate(0, 0, -1).Format("20060102"), in.Last.AddDate(0, 0, 1).Format("20060102")
		}
	}
	if from == "" {
		return nil, errors.New("there is no such incident")
	}
	out := struct {
		Enabled bool       `json:"enabled"`
		Items   []captured `json:"items"`
	}{Enabled: s.Config().Capture.Enabled, Items: []captured{}}
	s.Log.Add(journal.Entry{Event: "operator", Note: "opened what was captured of " + id})
	dir := s.Log.Dir()
	if dir == "" {
		return out, nil
	}
	files, _ := filepath.Glob(filepath.Join(dir, "events-*.jsonl"))
	sort.Strings(files)
	for _, p := range files {
		if day := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "events-"), ".jsonl"); day < from || day > to {
			continue
		}
		_ = journal.Scan(p, s.Guard.Keys(), id, func(e journal.Entry, _, text string) {
			if e.Event == "request" && e.Incident == id && text != "" {
				out.Items = append(out.Items, captured{Time: e.Time, Ref: e.Ref, Route: e.Route, Action: e.Action, Status: e.Status, Fields: fields(text)})
			}
		})
	}
	if n := len(out.Items); n > maxCaptured {
		out.Items = out.Items[n-maxCaptured:]
	}
	return out, nil
}

// fields reads the lines "name: value" that guard.captured wrote. A value never
// holds a line break, so a visitor cannot add a field of their own.
func fields(text string) [][2]string {
	var out [][2]string
	for _, l := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(l, ": "); ok && k != "" {
			out = append(out, [2]string{k, v})
		}
	}
	if len(out) == 0 {
		out = append(out, [2]string{"note", text})
	}
	return out
}
