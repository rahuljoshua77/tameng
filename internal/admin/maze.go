package admin

import (
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/maze"
)

// mazeView is all that the Maze page shows.
type mazeView struct {
	Settings     config.Maze    `json:"settings"` // in force, with the rules that apply
	BuiltinRules bool           `json:"builtin_rules"`
	Beside       bool           `json:"beside"` // saved by the dashboard beside the configuration
	Enforce      bool           `json:"enforce"`
	Threshold    float64        `json:"threshold"`
	Services     []maze.Service `json:"services"`
	Profiles     []maze.Profile `json:"profiles"` // all that can be chosen
	guard.MazeReport
}

func (s *Server) mazeRoutes(api func(string, func(*http.Request) (any, error))) {
	api("GET /api/maze", func(*http.Request) (any, error) {
		m, beside := s.Guard.MazeSettings()
		v := mazeView{Settings: m, BuiltinRules: m.Rules == nil, Beside: beside, Enforce: s.Guard.Enforcing(), Threshold: maze.Threshold(m.Sensitivity, m.Threshold),
			Services: maze.Services(), Profiles: maze.Profiles(m.Profiles), MazeReport: s.Guard.MazeReport()}
		v.Settings.Rules = m.EffectiveRules()
		// Who changes the settings may send null for a list, and the page reads lists.
		for _, l := range []*[]string{&v.Settings.SpareAgents, &v.Settings.DisabledServices} {
			if *l == nil {
				*l = []string{}
			}
		}
		if v.Settings.Profiles == nil {
			v.Settings.Profiles = []maze.Profile{}
		}
		return v, nil
	})
	api("PATCH /api/maze", s.setMaze)
	api("DELETE /api/maze/override", func(*http.Request) (any, error) {
		s.Guard.ForgetMaze()
		s.Log.Add(journal.Entry{Event: "operator", Note: "maze: back to the settings of the configuration"})
		return map[string]bool{"ok": true}, nil
	})
	api("GET /api/maze/sessions/{client}", func(r *http.Request) (any, error) {
		v, ok := s.Guard.MazeVisitor(r.PathValue("client"))
		if !ok {
			return nil, errors.New("that visitor is not known to the maze")
		}
		return v, nil
	})
	api("POST /api/maze/sessions/{client}/release", func(r *http.Request) (any, error) {
		client := r.PathValue("client")
		if !s.Guard.ReleaseMaze(client) {
			return nil, errors.New("that visitor is not known to the maze")
		}
		s.Log.Add(journal.Entry{Event: "operator", Client: client, Note: "let out of the maze"})
		return map[string]bool{"ok": true}, nil
	})
	api("POST /api/maze/test", s.tryMaze)
}

// setMaze changes settings of the maze. They are written to the configuration
// file, and where that cannot be done, to the data directory.
func (s *Server) setMaze(r *http.Request) (any, error) {
	patch, err := io.ReadAll(io.LimitReader(r.Body, 256<<10))
	if err != nil {
		return nil, err
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(patch, &keys); err != nil || len(keys) == 0 {
		return nil, errors.New("send a JSON object with the settings to change")
	}
	next, _ := s.Guard.MazeSettings()
	// A list that is sent replaces the old one. Decoding over it would write into
	// the settings that are in force, and keep fields of old entries.
	if keys["rules"] != nil {
		next.Rules = nil
	}
	if keys["profiles"] != nil {
		next.Profiles = nil
	}
	if keys["spare_agents"] != nil {
		next.SpareAgents = nil
	}
	if keys["disabled_services"] != nil {
		next.DisabledServices = nil
	}
	dec := json.NewDecoder(strings.NewReader(string(patch)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&next); err != nil {
		return nil, err
	}
	if err := next.Validate(); err != nil {
		return nil, err
	}
	block, err := json.Marshal(map[string]any{"maze": next})
	if err != nil {
		return nil, err
	}
	saved := "configuration"
	switch err := s.Update(block); {
	case err == nil:
		s.Guard.ForgetMaze() // what was saved beside the configuration is in it now
	case errors.Is(err, config.ErrReadOnly):
		kept, err := s.Guard.SetMaze(next)
		if err != nil {
			return nil, err
		}
		saved = map[bool]string{true: "data", false: "memory"}[kept]
	default:
		return nil, err
	}
	s.Log.Add(journal.Entry{Event: "operator", Note: "maze settings changed: " + keysOf(patch)})
	return map[string]string{"saved": saved}, nil
}

// tryMaze asks the rules about a request that the operator describes. Nothing is
// sent, caught or counted.
func (s *Server) tryMaze(r *http.Request) (any, error) {
	var in struct {
		Path         string      `json:"path"`
		Method       string      `json:"method"`
		UserAgent    string      `json:"user_agent"`
		Detected     string      `json:"detected"`
		Signals      []string    `json:"signals"`
		Honeytoken   bool        `json:"honeytoken"`
		DecoyPath    bool        `json:"decoy_path"`
		Refused      bool        `json:"refused"`
		Score        float64     `json:"score"`
		RequestScore float64     `json:"request_score"`
		Confidence   string      `json:"confidence"`
		Requests     int         `json:"requests"`
		Rules        []maze.Rule `json:"rules"` // a draft; null asks the rules in force
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, errors.New("send a JSON object that describes a request: " + err.Error())
	}
	if !strings.HasPrefix(in.Path, "/") || len(in.Path) > 2048 {
		return nil, errors.New("path starts with /")
	}
	hit, watched, err := s.Guard.TryMaze(in.Rules, maze.Facts{Path: inspect.CanonicalPath(in.Path), Method: cmp.Or(strings.ToUpper(in.Method), http.MethodGet), Agent: in.UserAgent,
		Detected: in.Detected, Signals: in.Signals, Honeytoken: in.Honeytoken, DecoyPath: in.DecoyPath, Refused: in.Refused, RequestScore: in.RequestScore,
		Score: in.Score, Confidence: maze.ParseConfidence(in.Confidence), Requests: in.Requests})
	if err != nil {
		return nil, err
	}
	m, _ := s.Guard.MazeSettings()
	out := map[string]any{"rule": "", "action": "", "reasons": []string{}, "watched": []string{}, "threshold": maze.Threshold(m.Sensitivity, m.Threshold)}
	if hit != nil {
		out["rule"], out["action"], out["reasons"] = hit.Rule.ID, hit.Rule.Action, hit.Reasons
	}
	noted := []string{}
	for _, w := range watched {
		noted = append(noted, w.Rule.ID)
	}
	out["watched"] = noted
	return out, nil
}
