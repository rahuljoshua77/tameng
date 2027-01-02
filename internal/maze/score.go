package maze

import (
	"fmt"
	"math"
	"slices"
	"time"
)

// Confidence says on how many independent kinds of evidence a score rests.
type Confidence int

// The levels of confidence.
const (
	NoConfidence Confidence = iota
	Low
	Medium
	High
)

func (c Confidence) String() string {
	return [...]string{"none", "low", "medium", "high"}[min(max(c, NoConfidence), High)]
}

// ParseConfidence reads low, medium or high, and NoConfidence for anything else.
func ParseConfidence(s string) Confidence {
	switch s {
	case "low":
		return Low
	case "medium":
		return Medium
	case "high":
		return High
	}
	return NoConfidence
}

// What a visitor probably is. None of these is read from the name that its
// program gives itself, which anybody can choose.
const (
	Agent    = "probable-ai-agent"      // reads the pages, pauses, and acts on what they say
	Follower = "link-following-program" // opens what the pages name, without pausing
	Scanner  = "automated-scanner"      // tries many things, whatever the answers say
	Manual   = "manual-probing"         // tries attacks at the pace of a person
	Unclear  = "unclear"
)

// Sighting is what one request adds to the picture of its sender.
type Sighting struct {
	At         time.Time
	Detected   string   // the attack method of the request, "" when it is clean
	Content    []string // attack methods that the content of the request shows
	Refused    bool
	Honeytoken bool
	DecoyPath  bool
	Steered    bool // the browser says that a program steers it
	Asset      bool // a script, a style sheet or a picture
	Referred   bool // it names a page of the same site as referrer
	Browser    bool // it carries what only browsers send
}

// Observed is what is known about one visitor, gathered over its requests.
type Observed struct {
	Requests   int            `json:"requests"`
	Suspicious int            `json:"suspicious"`
	Refused    int            `json:"refused"`
	Honeytoken bool           `json:"honeytoken"`
	DecoyPath  bool           `json:"decoy_path"`
	Steered    bool           `json:"steered"`
	Methods    map[string]int `json:"methods,omitempty"`
	Content    []string       `json:"content,omitempty"`
	Assets     int            `json:"assets"`
	Referred   int            `json:"referred"`
	Browser    int            `json:"browser"`
	Followed   int            `json:"followed"` // addresses that only an answer of the maze had named
	Pauses     int            `json:"pauses"`   // of them after as long a pause as reading takes
	Tokens     int            `json:"tokens"`   // credentials taken from the maze and used
	Program    string         `json:"program,omitempty"`
	Gaps       Gaps           `json:"gaps"`
	Last       time.Time      `json:"last"`
}

// Reading takes a model or a person a moment; a crawler that only collects links
// does not stop for it.
const (
	pauseMin = 2 * time.Second
	pauseMax = 3 * time.Minute
)

// Gaps keeps how far apart the requests of a visitor are, without keeping them.
type Gaps struct {
	N    int     `json:"n"`
	Mean float64 `json:"mean"` // seconds
	M2   float64 `json:"m2"`
}

// Add counts one gap.
func (g *Gaps) Add(seconds float64) {
	g.N++
	d := seconds - g.Mean
	g.Mean += d / float64(g.N)
	g.M2 += d * (seconds - g.Mean)
}

// Variation is how uneven the gaps are, 0 for a metronome.
func (g Gaps) Variation() float64 {
	if g.N < 2 || g.Mean <= 0 {
		return math.Inf(1)
	}
	return math.Sqrt(g.M2/float64(g.N-1)) / g.Mean
}

// Add takes one request into account.
func (o *Observed) Add(s Sighting) {
	if gap := s.At.Sub(o.Last); !o.Last.IsZero() && gap >= 0 && gap < time.Minute {
		o.Gaps.Add(gap.Seconds())
	}
	o.Last = s.At
	o.Requests++
	if s.Detected != "" {
		o.Suspicious++
		if o.Methods == nil {
			o.Methods = map[string]int{}
		}
		o.Methods[s.Detected]++
	}
	for _, m := range s.Content {
		if len(o.Content) < 16 && !slices.Contains(o.Content, m) {
			o.Content = append(o.Content, m)
		}
	}
	count := func(n *int, yes bool) {
		if yes {
			*n++
		}
	}
	count(&o.Refused, s.Refused)
	count(&o.Assets, s.Asset)
	count(&o.Referred, s.Referred)
	count(&o.Browser, s.Browser)
	o.Honeytoken = o.Honeytoken || s.Honeytoken
	o.DecoyPath = o.DecoyPath || s.DecoyPath
	o.Steered = o.Steered || s.Steered
}

// Lead notes that the visitor opened what only an answer of the maze had named,
// after it had waited for the given time.
func (o *Observed) Lead(after time.Duration) {
	o.Followed++
	if after >= pauseMin && after <= pauseMax {
		o.Pauses++
	}
}

// Factor is one reason for a threat score.
type Factor struct {
	Name   string `json:"name"`
	Points int    `json:"points"`
	kind   string // independent kinds of evidence raise the confidence
}

// Assessment is the threat score of a visitor with its reasons.
type Assessment struct {
	Score      float64    `json:"score"` // 0 to 100
	Confidence Confidence `json:"-"`
	Level      string     `json:"confidence"`
	Verdict    string     `json:"verdict"`
	Factors    []Factor   `json:"factors"`
}

// Assess weighs what is known. The same observations always give the same result,
// and every point of it is named.
func Assess(o Observed) Assessment {
	var a Assessment
	add := func(points int, kind, format string, args ...any) {
		a.Factors = append(a.Factors, Factor{Name: fmt.Sprintf(format, args...), Points: points, kind: kind})
	}
	has := func(methods ...string) bool {
		return slices.ContainsFunc(methods, func(m string) bool { return o.Methods[m] > 0 })
	}
	if o.Honeytoken {
		add(60, "decoy", "a decoy credential was used")
	}
	if o.DecoyPath {
		add(35, "decoy", "an address that exists only to be found was opened")
	}
	if has("content-discovery") {
		add(25, "behaviour", "guesses paths that do not exist")
	}
	if has("scanner-tooling") || o.Steered {
		add(20, "tooling", "shows the marks of scanning or steering tools")
	}
	if has("param-mining", "payload-probing") {
		add(20, "behaviour", "probes parameters with many values")
	}
	if has("secret-file-probe", "spec-probe", "graphql-introspection", "frontend-harvest") {
		add(15, "behaviour", "asks for what no visitor has a use for")
	}
	if has("data-scrape") {
		add(15, "behaviour", "collects records in bulk")
	}
	if n := len(o.Content); n > 0 {
		add(min(10*n, 30), "content", "requests with attack patterns of %d kinds", n)
	}
	if o.Refused >= 3 {
		add(10, "behaviour", "goes on after %d refusals", o.Refused)
	}
	if o.Gaps.N >= 10 && o.Gaps.Mean < .3 {
		add(15, "behaviour", "requests come faster than a person clicks")
	}
	if o.Gaps.N >= 10 && o.Gaps.Mean < 5 && o.Gaps.Variation() < .15 {
		add(10, "behaviour", "requests come at machine-even intervals")
	}
	if o.Requests >= 10 && o.Assets == 0 && o.Referred == 0 {
		add(10, "behaviour", "asks for pages and never for what they are made of")
	}
	if o.Program != "" && o.Program != "browser" && o.Program != "(no name)" {
		add(5, "", "calls itself a program, which alone proves nothing")
	}
	if o.Followed > 0 {
		add(15, "deception", "opened %d addresses that only the maze had named", o.Followed)
	}
	if o.Tokens > 0 {
		add(30, "deception", "used a credential that it had found in the maze")
	}

	kinds := map[string]bool{}
	total := 0
	for _, f := range a.Factors {
		total += f.Points
		if f.kind != "" {
			kinds[f.kind] = true
		}
	}
	a.Score = float64(min(total, 100))
	switch {
	case o.Honeytoken || o.Tokens > 0 || len(kinds) >= 3:
		a.Confidence = High
	default:
		a.Confidence = Confidence(len(kinds)) // 0, 1 or 2
	}
	a.Level = a.Confidence.String()
	a.Verdict = classify(o)
	return a
}

// classify says what kind of visitor the behaviour points to.
func classify(o Observed) string {
	automated := o.Steered || o.Gaps.N >= 10 && o.Gaps.Mean < 1 ||
		slices.ContainsFunc([]string{"content-discovery", "scanner-tooling", "param-mining", "payload-probing", "data-scrape"}, func(m string) bool { return o.Methods[m] > 0 })
	browser := o.Browser*2 > o.Requests
	switch {
	case o.Followed >= 3 && o.Pauses >= 2 && (automated || !browser):
		return Agent
	case o.Followed >= 3 && o.Pauses >= 2:
		return Manual // reads and follows with a browser, as a person does
	case o.Followed >= 3:
		return Follower
	case automated:
		return Scanner
	case o.Honeytoken || o.DecoyPath || len(o.Content) > 0:
		return Manual
	}
	return Unclear
}

// Threshold is the score from which a visitor counts as qualified. override is a
// score that the operator set, 0 for the one of the sensitivity.
func Threshold(sensitivity string, override int) float64 {
	if override > 0 {
		return float64(override)
	}
	switch sensitivity {
	case "low":
		return 70
	case "high":
		return 35
	}
	return 50
}
