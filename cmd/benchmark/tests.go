package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"github.com/rahuljoshua77/tameng/internal/lab"
)

// test is one line of a file made by scripts/convert-tests.rb from the tests
// that other projects publish for their own rules.
type test struct {
	ID       string            `json:"id"`
	Group    string            `json:"group"`
	Kind     string            `json:"kind"` // attack | harmless | leak | harmless-response
	Level    int               `json:"level"`
	Raw      []byte            `json:"raw"`
	Status   int               `json:"status"` // of the application's answer, for leaks
	RHeaders map[string]string `json:"rheaders"`
	Body     []byte            `json:"body"`
}

type tally struct{ n, stopped, seen int }

// published replays the tests of other projects. Every request meets a new
// gateway, so that nothing is refused because of an earlier one.
func published(name string) {
	raw, err := os.ReadFile(name)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var list []test
	for line := range bytes.Lines(raw) {
		var t test
		if err := json.Unmarshal(line, &t); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		// Halves are formed by rule, because the tests of one rule are alike.
		if rule := t.ID[:max(0, strings.LastIndexAny(t.ID, "-#"))]; chosen(rule) && t.Level <= *level {
			list = append(list, t)
		}
	}
	var mu sync.Mutex
	sums := map[string]*tally{}
	var lines []string
	each(len(list), func(i int) {
		t := list[i]
		stopped, seen, why := replay(t)
		mu.Lock()
		defer mu.Unlock()
		for _, k := range []string{t.Kind + "  " + t.Group, t.Kind + "  all"} {
			if sums[k] == nil {
				sums[k] = &tally{}
			}
			sums[k].n++
			if stopped {
				sums[k].stopped++
			}
			if seen {
				sums[k].seen++
			}
		}
		if wrong := stopped == strings.HasPrefix(t.Kind, "harmless"); *show && wrong {
			lines = append(lines, fmt.Sprintf("%s\t%s\t%s\t%s", t.Kind, t.Group, t.ID, why))
		}
	})
	keys := make([]string, 0, len(sums))
	for k := range sums {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	fmt.Printf("%-64s %6s %9s %8s %9s\n", "", "tests", "stopped", "share", "noticed")
	for _, k := range keys {
		s := sums[k]
		fmt.Printf("%-64s %6d %9d %7.1f%% %9d\n", k, s.n, s.stopped, share(s.stopped, s.n), s.seen)
	}
	slices.Sort(lines)
	for _, l := range lines {
		fmt.Println(l)
	}
}

func replay(t test) (stopped, seen bool, why string) {
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(t.Raw)))
	if err != nil {
		return true, true, "not a valid request: " + err.Error()
	}
	leak := t.Status != 0
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if !leak {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "ok")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		for k, v := range t.RHeaders {
			w.Header().Set(k, v)
		}
		w.WriteHeader(t.Status)
		_, _ = w.Write(t.Body)
	})
	g, err := lab.New("enforce", app, nil)
	if err != nil {
		panic(err)
	}
	cfg := config.Default()
	cfg.Maze.Enabled = false // this is about refusals
	cfg.Upstream, cfg.Mode, cfg.App.OwnHosts = "http://site.invalid", "enforce", []string{"www.example.com", "localhost"}
	if *hard {
		cfg.App.StrictPaths = []string{"/"}
	}
	if err := g.Guard.Apply(cfg); err != nil {
		panic(err)
	}
	req.RemoteAddr = "203.0.113.9:4000"
	w := httptest.NewRecorder()
	g.Guard.ServeHTTP(w, req)
	for _, in := range g.Brain.List("", 0) {
		for _, f := range in.Findings {
			seen = seen || f.Confidence >= decide.ObserveAt
			why += fmt.Sprintf("%s %.2f in %s; ", f.Rule, f.Confidence, f.Where)
		}
	}
	if leak {
		return !bytes.Contains(w.Body.Bytes(), t.Body), seen, why
	}
	return w.Code >= 400, seen, why
}
