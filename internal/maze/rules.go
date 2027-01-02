// Package maze decides who is led into the invented environment of the gateway
// and what that environment is called. It holds no state and touches nothing:
// rules are data, and a rule can only compare what the gateway already knows
// about a request, never run anything.
package maze

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// What a rule does with a request that fits it.
const (
	Trap  = "maze"  // lead the visitor into the maze
	Spare = "spare" // keep it out, and ask no rule of lower priority
	Watch = "watch" // only note it, and go on to the next rule
)

// Limits of a rule set. Rules are edited by people on the dashboard, and every
// one of them is asked about suspicious requests.
const (
	maxRules    = 64
	maxListed   = 32
	maxPath     = 128
	maxNote     = 200
	maxPriority = 1000
)

// Rule leads, spares or watches the visitors whose requests fit When.
type Rule struct {
	ID       string `json:"id"`
	Enabled  bool   `json:"enabled"`
	Priority int    `json:"priority"` // the higher one is asked first
	Note     string `json:"note,omitempty"`
	When     Match  `json:"when"`
	Action   string `json:"action"`            // maze, spare or watch
	Profile  string `json:"profile,omitempty"` // what the environment looks like for whom this rule catches
}

// Match is the condition of a rule. Every field that is set must hold; within a
// list, one entry is enough.
type Match struct {
	Paths           []string `json:"paths,omitempty"`             // such as /admin/* or *.php; * stands for anything
	Methods         []string `json:"methods,omitempty"`           // HTTP methods
	Detected        []string `json:"detected,omitempty"`          // attack methods of the catalogue
	Signals         []string `json:"signals,omitempty"`           // rules that found something, * allowed
	UserAgents      []string `json:"user_agents,omitempty"`       // prefixes; never enough to lead into the maze
	Honeytoken      bool     `json:"honeytoken,omitempty"`        // a decoy credential is used
	DecoyPath       bool     `json:"decoy_path,omitempty"`        // an address of decoy_paths is opened
	Refused         bool     `json:"refused,omitempty"`           // the request is refused or blocked
	OverThreshold   bool     `json:"over_threshold,omitempty"`    // the threat score of the visitor reaches the threshold
	MinScore        float64  `json:"min_score,omitempty"`         // threat score of the visitor, 0 to 100
	MinRequestScore float64  `json:"min_request_score,omitempty"` // score of this request, 0 to 1
	MinConfidence   string   `json:"min_confidence,omitempty"`    // low, medium or high
	MinRequests     int      `json:"min_requests,omitempty"`      // suspicious requests of the visitor so far
}

// Facts are what is known about one request and its sender.
type Facts struct {
	Path, Method, Agent string
	Detected            string
	Signals             []string
	Honeytoken          bool
	DecoyPath           bool
	Refused             bool
	RequestScore        float64
	Score               float64
	Threshold           float64
	Confidence          Confidence
	Requests            int
}

// Automated are the methods that a person at a keyboard does not use.
func Automated() []string {
	return []string{"content-discovery", "scanner-tooling", "param-mining", "payload-probing",
		"secret-file-probe", "spec-probe", "frontend-harvest", "graphql-introspection", "data-scrape"}
}

// DefaultRules lead in only whom the gateway would refuse anyway, or who touches
// something that exists only to be found.
func DefaultRules() []Rule {
	return []Rule{
		{ID: "honeytoken", Enabled: true, Priority: 100, Action: Trap, Note: "A decoy credential is used.", When: Match{Honeytoken: true}},
		{ID: "decoy-path", Enabled: true, Priority: 90, Action: Trap, Note: "An address that exists only to be found is opened.", When: Match{DecoyPath: true}},
		{ID: "program-behaviour", Enabled: true, Priority: 80, Action: Trap, Note: "Refused for the way of a program: scanning, guessing, probing, scraping.", When: Match{Refused: true, Detected: Automated()}},
		{ID: "threat-score", Enabled: true, Priority: 50, Action: Trap, Note: "Refused, and enough independent evidence about the visitor.", When: Match{Refused: true, OverThreshold: true, MinConfidence: "medium"}},
		{ID: "foreign-admin-tools", Enabled: false, Priority: 40, Action: Trap, Note: "Switch on only if your site is not made with PHP or WordPress.",
			When: Match{Paths: []string{"/wp-login.php", "/wp-admin/*", "/xmlrpc.php", "/phpmyadmin/*", "*.php"}}},
	}
}

// Set is a checked list of rules, ready to be asked.
type Set struct {
	rules []Rule // enabled ones, highest priority first
	paths []string
}

// Compile checks the rules and orders them. profiles are the names that a rule
// may point at.
func Compile(rules []Rule, profiles []string) (*Set, error) {
	if err := Validate(rules, profiles); err != nil {
		return nil, err
	}
	s := &Set{}
	for _, r := range rules {
		if r.Enabled {
			s.rules = append(s.rules, r)
		}
	}
	slices.SortStableFunc(s.rules, func(a, b Rule) int { return cmp.Compare(b.Priority, a.Priority) })
	// A rule that asks for nothing but a path and the like can fit a request in
	// which nothing else was found. Those paths are all that a clean request is
	// compared with.
	for _, r := range s.rules {
		if m := r.When; len(m.Paths) > 0 && len(m.Detected) == 0 && len(m.Signals) == 0 && !m.Honeytoken && !m.DecoyPath && !m.Refused &&
			!m.OverThreshold && m.MinScore == 0 && m.MinRequestScore == 0 && m.MinConfidence == "" && m.MinRequests == 0 {
			s.paths = append(s.paths, m.Paths...)
		}
	}
	return s, nil
}

// Names says whether a rule can fit a request for this path although nothing in
// it is suspicious. It costs nothing but a comparison of strings.
func (s *Set) Names(path string) bool {
	return s != nil && slices.ContainsFunc(s.paths, func(p string) bool { return glob(strings.ToLower(p), strings.ToLower(path)) })
}

// Hit is a rule that fitted.
type Hit struct {
	Rule    Rule
	Reasons []string // the conditions that held, for the log
}

// Ask returns the first rule that decides about a request, or nil, and the rules
// that only watch and fitted before it.
func (s *Set) Ask(f Facts) (hit *Hit, watched []Hit) {
	if s == nil {
		return nil, nil
	}
	for _, r := range s.rules {
		reasons, fits := r.When.fits(f)
		if !fits {
			continue
		}
		if r.Action == Watch {
			watched = append(watched, Hit{r, reasons})
			continue
		}
		return &Hit{r, reasons}, watched
	}
	return nil, watched
}

// fits compares a request with a condition, and says which parts held.
func (m Match) fits(f Facts) (reasons []string, ok bool) {
	add := func(format string, a ...any) { reasons = append(reasons, fmt.Sprintf(format, a...)) }
	if len(m.Paths) > 0 {
		path := strings.ToLower(f.Path)
		i := slices.IndexFunc(m.Paths, func(p string) bool { return glob(strings.ToLower(p), path) })
		if i < 0 {
			return nil, false
		}
		add("path fits %s", m.Paths[i])
	}
	if len(m.Methods) > 0 {
		if !slices.ContainsFunc(m.Methods, func(x string) bool { return strings.EqualFold(x, f.Method) }) {
			return nil, false
		}
		add("method is %s", f.Method)
	}
	if len(m.Detected) > 0 {
		if !slices.Contains(m.Detected, f.Detected) {
			return nil, false
		}
		add("detected %s", f.Detected)
	}
	if len(m.Signals) > 0 {
		i := slices.IndexFunc(f.Signals, func(s string) bool {
			return slices.ContainsFunc(m.Signals, func(p string) bool { return glob(p, s) })
		})
		if i < 0 {
			return nil, false
		}
		add("signal %s", f.Signals[i])
	}
	if len(m.UserAgents) > 0 {
		agent := strings.ToLower(f.Agent)
		if !slices.ContainsFunc(m.UserAgents, func(p string) bool { return strings.HasPrefix(agent, strings.ToLower(p)) }) {
			return nil, false
		}
		add("the User-Agent fits")
	}
	for _, flag := range []struct {
		asked, is bool
		says      string
	}{{m.Honeytoken, f.Honeytoken, "a decoy credential is used"}, {m.DecoyPath, f.DecoyPath, "a decoy address is opened"}, {m.Refused, f.Refused, "the request is refused"}} {
		if flag.asked {
			if !flag.is {
				return nil, false
			}
			add("%s", flag.says)
		}
	}
	if m.OverThreshold {
		if f.Score < f.Threshold {
			return nil, false
		}
		add("threat score %.0f reaches %.0f", f.Score, f.Threshold)
	}
	if m.MinScore > 0 {
		if f.Score < m.MinScore {
			return nil, false
		}
		add("threat score %.0f of at least %.0f", f.Score, m.MinScore)
	}
	if m.MinRequestScore > 0 {
		if f.RequestScore < m.MinRequestScore {
			return nil, false
		}
		add("request score %.2f", f.RequestScore)
	}
	if m.MinConfidence != "" {
		if f.Confidence < ParseConfidence(m.MinConfidence) {
			return nil, false
		}
		add("confidence %s", f.Confidence)
	}
	if m.MinRequests > 0 {
		if f.Requests < m.MinRequests {
			return nil, false
		}
		add("%d suspicious requests", f.Requests)
	}
	return reasons, len(reasons) > 0 // a rule without a condition fits nothing
}

// glob compares s with a pattern in which * stands for anything, also for /.
func glob(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return s == pattern
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

var (
	reRuleID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	reSignal = regexp.MustCompile(`^[a-z0-9.*_-]{1,64}$`)
	reVerb   = regexp.MustCompile(`^[A-Z]{3,12}$`)
)

// Validate checks a rule set. It refuses what would catch everybody, and what
// would judge a visitor by nothing but the name that its program gives itself.
func Validate(rules []Rule, profiles []string) error {
	if len(rules) > maxRules {
		return fmt.Errorf("maze.rules: at most %d rules", maxRules)
	}
	var errs []error
	seen := map[string]bool{}
	for i, r := range rules {
		name := cmp.Or(r.ID, fmt.Sprintf("number %d", i+1))
		bad := func(f string, a ...any) {
			errs = append(errs, fmt.Errorf("maze rule %s: "+f, append([]any{name}, a...)...))
		}
		if !reRuleID.MatchString(r.ID) {
			bad("the id is up to 40 small letters, digits and hyphens")
		}
		if seen[r.ID] {
			bad("the id is used twice")
		}
		seen[r.ID] = true
		if r.Action != Trap && r.Action != Spare && r.Action != Watch {
			bad("action is maze, spare or watch, not %q", r.Action)
		}
		if r.Priority < 0 || r.Priority > maxPriority {
			bad("priority is 0 to %d", maxPriority)
		}
		if len(r.Note) > maxNote {
			bad("the note is longer than %d characters", maxNote)
		}
		if r.Profile != "" && !slices.Contains(profiles, r.Profile) {
			bad("there is no profile %q", r.Profile)
		}
		m := r.When
		if max(len(m.Paths), len(m.Methods), len(m.Detected), len(m.Signals), len(m.UserAgents)) > maxListed {
			bad("a list has at most %d entries", maxListed)
		}
		everything := false
		for _, p := range m.Paths {
			if len(p) > maxPath || !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "*") {
				bad("path %q starts with / or * and has at most %d characters", p, maxPath)
			}
			everything = everything || strings.Trim(p, "/*") == ""
		}
		for _, v := range m.Methods {
			if !reVerb.MatchString(v) {
				bad("%q is not an HTTP method in capitals", v)
			}
		}
		for _, d := range m.Detected {
			if _, ok := core.MethodByID(d); !ok {
				bad("unknown attack method %q, see docs/attack-map.md", d)
			}
		}
		for _, s := range m.Signals {
			if !reSignal.MatchString(s) {
				bad("%q is not the name of a rule", s)
			}
		}
		for _, a := range m.UserAgents {
			if len(a) < 4 {
				bad("user agent %q: use at least four characters", a)
			}
		}
		if m.MinScore < 0 || m.MinScore > 100 {
			bad("min_score is 0 to 100")
		}
		if m.MinRequestScore < 0 || m.MinRequestScore > 1 {
			bad("min_request_score is 0 to 1")
		}
		if m.MinConfidence != "" && ParseConfidence(m.MinConfidence) == NoConfidence {
			bad("min_confidence is low, medium or high")
		}
		if m.MinRequests < 0 || m.MinRequests > 10000 {
			bad("min_requests is 0 to 10000")
		}
		evidence := len(m.Detected) > 0 || len(m.Signals) > 0 || m.Honeytoken || m.DecoyPath || m.Refused || m.OverThreshold ||
			m.MinScore > 0 || m.MinRequestScore > 0 || m.MinConfidence != "" || m.MinRequests > 0
		if !evidence && len(m.Paths) == 0 && (r.Action == Trap || len(m.UserAgents) == 0 && len(m.Methods) == 0) {
			bad("it needs a condition; a User-Agent or an HTTP method alone never leads into the maze")
		}
		if r.Action == Trap && everything && !evidence {
			bad("a path that fits everything would lead every visitor into the maze")
		}
	}
	return errors.Join(errs...)
}
