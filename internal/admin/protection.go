package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/protect"
)

// ruleView is a rule with its switch. On says what its own switch says, also
// while the whole module is off.
type ruleView struct {
	ID     string `json:"id"`
	Title  string `json:"title,omitempty"`
	Method string `json:"method"`
	On     bool   `json:"on"`
}

type moduleView struct {
	protect.Module
	On    bool       `json:"on"`
	Rules []ruleView `json:"rules"`
}

// protectionView is all that the Protection page shows.
type protectionView struct {
	Modules []moduleView `json:"modules"`
	Beside  bool         `json:"beside"` // saved by the dashboard beside the configuration
	Enforce bool         `json:"enforce"`
	Maze    bool         `json:"maze"`
}

func (s *Server) protectionRoutes(api func(string, func(*http.Request) (any, error))) {
	api("GET /api/protection", func(*http.Request) (any, error) { return s.protection(), nil })
	api("PATCH /api/protection", s.setProtection)
	api("DELETE /api/protection/override", func(*http.Request) (any, error) {
		s.switching.Lock()
		defer s.switching.Unlock()
		s.Guard.ForgetProtection()
		s.Log.Add(journal.Entry{Event: "operator", Note: "protection: back to the switches of the configuration"})
		return map[string]bool{"ok": true}, nil
	})
}

func (s *Server) protection() protectionView {
	off, beside := s.Guard.Protection()
	m, _ := s.Guard.MazeSettings()
	v := protectionView{Beside: beside, Enforce: s.Guard.Enforcing(), Maze: m.Enabled}
	rules := map[string][]ruleView{}
	add := func(id, title, method string) {
		module := protect.ModuleOf(id, method)
		rules[module] = append(rules[module], ruleView{id, title, method, !slices.Contains(off.DisabledRules, id)})
	}
	for _, r := range protect.Rules() {
		add(r.ID, "", r.Method)
	}
	known := map[string]bool{}
	for _, k := range s.Guard.Rules() {
		known["known."+k.ID] = true
		add("known."+k.ID, k.Title, k.Method)
	}
	// A rule can be off whose file is gone. It is off again when the file returns,
	// so it stays in the list.
	for _, id := range off.DisabledRules {
		if strings.HasPrefix(id, "known.") && !known[id] {
			add(id, "not in any file at the moment", "")
		}
	}
	for _, x := range protect.Modules() {
		list := rules[x.ID]
		if list == nil {
			list = []ruleView{}
		}
		v.Modules = append(v.Modules, moduleView{x, !slices.Contains(off.DisabledModules, x.ID), list})
	}
	return v
}

// setProtection switches modules and rules on or off. Like the settings of the
// maze, that is written to the configuration file, and where that cannot be done,
// to the data directory.
func (s *Server) setProtection(r *http.Request) (any, error) {
	var in struct {
		Modules map[string]*bool `json:"modules"`
		Rules   map[string]*bool `json:"rules"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 512<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || len(in.Modules)+len(in.Rules) == 0 {
		return nil, errors.New(`name modules or rules with true or false, for example {"modules":{"xss":false}}`)
	}
	s.switching.Lock() // two changes at the same time would each forget the other
	defer s.switching.Unlock()
	next, _ := s.Guard.Protection()
	var on, off []string
	note := func(name string, to bool) {
		if to {
			on = append(on, name)
		} else {
			off = append(off, name)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(in.Modules)) {
		to := in.Modules[id]
		if to == nil || !protect.ModuleExists(id) {
			return nil, fmt.Errorf("there is no module %q, or it is neither true nor false", id)
		}
		next = next.SwitchModule(id, *to)
		note("module "+id, *to)
	}
	for _, id := range slices.Sorted(maps.Keys(in.Rules)) {
		to := in.Rules[id]
		if to == nil || !protect.RuleExists(id) || !*to && !s.ruleIsThere(id) {
			return nil, fmt.Errorf("there is no rule %q, or it is neither true nor false", id)
		}
		next = next.SwitchRule(id, *to)
		note("rule "+id, *to)
	}
	if err := next.Validate(); err != nil {
		return nil, err
	}
	block, err := json.Marshal(map[string]any{"protection": next})
	if err != nil {
		return nil, err
	}
	saved := "configuration"
	switch err := s.Update(block); {
	case err == nil:
		s.Guard.ForgetProtection() // what was saved beside the configuration is in it now
	case errors.Is(err, config.ErrReadOnly):
		kept, err := s.Guard.SetProtection(next)
		if err != nil {
			return nil, err
		}
		saved = map[bool]string{true: "data", false: "memory"}[kept]
	default:
		return nil, err
	}
	if len(off) > 0 {
		s.Log.Add(journal.Entry{Event: "operator", Note: "protection switched off: " + few(off)})
	}
	if len(on) > 0 {
		s.Log.Add(journal.Entry{Event: "operator", Note: "protection switched on: " + few(on)})
	}
	return map[string]string{"saved": saved}, nil
}

// ruleIsThere tells whether a rule can be switched off: one of the program, or
// one that is in a file right now. A misspelled one would seem to be off.
func (s *Server) ruleIsThere(id string) bool {
	name, known := strings.CutPrefix(id, "known.")
	if !known {
		return true
	}
	off, _ := s.Guard.Protection()
	if slices.Contains(off.DisabledRules, id) {
		return true
	}
	for _, k := range s.Guard.Rules() {
		if k.ID == name {
			return true
		}
	}
	return false
}

// few keeps a note in the journal short.
func few(names []string) string {
	const most = 20
	if len(names) <= most {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:most], ", "), len(names)-most)
}
