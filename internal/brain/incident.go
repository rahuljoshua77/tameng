// Package brain groups evidence into incidents, ranks them, consults the AI
// panel and applies the outcome under fixed rules.
package brain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/ai"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"github.com/rahuljoshua77/tameng/internal/inspect"
)

// Status of an incident.
const (
	Open          = "open"
	Confirmed     = "confirmed"      // operator, or panel plus strong evidence
	FalsePositive = "false_positive" // operator
	AutoReleased  = "auto_released"  // panel agreed it was harmless
	Closed        = "closed"         // no activity for a day
)

// Finding is one rule's contribution to an incident.
type Finding struct {
	Rule       string      `json:"rule"`
	Method     string      `json:"method"`
	Family     core.Family `json:"family"`
	Confidence float64     `json:"confidence"`
	Where      string      `json:"where"`
	Route      string      `json:"route"`
	Evidence   string      `json:"evidence"`
	Count      int         `json:"count"`
	Decisive   bool        `json:"decisive"`
	LastRef    string      `json:"last_ref"`
}

// Incident is everything one actor did that was worth recording.
type Incident struct {
	ID          string         `json:"id"`
	Client      string         `json:"client"`
	Address     string         `json:"address"`
	Session     string         `json:"session,omitempty"`
	Wave        string         `json:"wave,omitempty"`
	First       time.Time      `json:"first"`
	Last        time.Time      `json:"last"`
	Requests    int            `json:"requests"`
	Refused     int            `json:"refused"`
	Reached     int            `json:"reached"` // suspicious requests that the application answered
	Campaign    string         `json:"campaign,omitempty"`
	Stage       string         `json:"stage"`
	Method      string         `json:"method"`
	Methods     map[string]int `json:"methods"`
	Routes      map[string]int `json:"routes"`
	Statuses    map[string]int `json:"statuses"`
	Findings    []*Finding     `json:"findings"`
	Score       float64        `json:"score"`
	Succeeded   bool           `json:"succeeded"`
	Trusted     bool           `json:"trusted"`
	Injection   bool           `json:"injection"` // contains text aimed at the AI
	Priority    int            `json:"priority"`
	Level       string         `json:"level"`
	Notified    string         `json:"notified,omitempty"` // level of the last message about it
	NotifiedHit bool           `json:"notified_hit,omitempty"`
	Why         []string       `json:"why"`
	Status      string         `json:"status"`
	Resolved    string         `json:"resolved_by,omitempty"`
	Triage      *Opinion       `json:"triage,omitempty"`
	Skeptic     *Opinion       `json:"skeptic,omitempty"`
	Looks       int            `json:"looks,omitempty"`    // how often the AI was asked about it
	Accused     bool           `json:"accused,omitempty"`  // one model called it an attack at some time
	Released    bool           `json:"released,omitempty"` // the AI has let it go once
	Panel       string         `json:"panel,omitempty"`    // agreed_malicious | agreed_benign | split
	Patch       string         `json:"patch,omitempty"`
	Refs        []string       `json:"refs"`
	Trail       []Step         `json:"trail,omitempty"`

	askedAt    time.Time
	askedState string
}

// Step is one request of an incident, so that a person can follow how the
// evidence built up.
type Step struct {
	Time    time.Time `json:"time"`
	Ref     string    `json:"ref"`
	Route   string    `json:"route"`
	Rule    string    `json:"rule"` // the strongest one
	Action  string    `json:"action"`
	Score   float64   `json:"score"`
	Status  int       `json:"status"`
	Refused bool      `json:"refused"`
}

// maxTrail is how many steps are kept: the first few and the latest.
const maxTrail, keepFirst = 24, 6

func (in *Incident) follow(r Report, now time.Time) {
	s := Step{Time: now, Ref: r.Ref, Route: r.Route, Action: string(r.Decision.Action), Score: math.Round(r.Decision.Score*1000) / 1000, Status: r.Status, Refused: r.Refused}
	best := 0.0
	for _, x := range r.Signals {
		if x.Confidence > best {
			best, s.Rule = x.Confidence, x.Rule
		}
	}
	if len(in.Trail) >= maxTrail {
		in.Trail = append(in.Trail[:keepFirst:keepFirst], in.Trail[keepFirst+1:]...)
	}
	in.Trail = append(in.Trail, s)
}

// Opinion is a stored AI verdict.
type Opinion struct {
	Model      string    `json:"model"`
	Verdict    string    `json:"verdict"`
	Confidence float64   `json:"confidence"`
	Method     string    `json:"method"`
	Reason     string    `json:"reason"`
	Next       string    `json:"next"`
	Quotes     []string  `json:"quotes"`
	At         time.Time `json:"at"`
}

func opinion(v ai.Verdict, at time.Time) *Opinion {
	return &Opinion{Model: v.Model, Verdict: v.Verdict, Confidence: v.Confidence, Method: v.Method, Reason: v.Reason, Next: v.Next, Quotes: v.Quotes, At: at}
}

func (in *Incident) decisive() bool {
	for _, f := range in.Findings {
		if f.Decisive {
			return true
		}
	}
	return false
}

func (in *Incident) rules() []string {
	out := make([]string, 0, len(in.Findings))
	for _, f := range in.Findings {
		if f.Confidence >= decide.ObserveAt {
			out = append(out, f.Rule)
		}
	}
	return out
}

const maxFindings = 24

func (in *Incident) absorb(route, ref string, signals []core.Signal) {
	for _, s := range signals {
		if s.Confidence < .2 {
			continue
		}
		in.Methods[s.Method]++
		in.Injection = in.Injection || s.Method == "prompt-injection"
		var hit *Finding
		for _, f := range in.Findings {
			if f.Rule == s.Rule && f.Where == s.Where && f.Route == route {
				hit = f
				break
			}
		}
		if hit == nil {
			if n := len(in.Findings); n >= maxFindings {
				// Weak evidence that came first must not hide the attack that follows.
				if in.Findings[n-1].Confidence >= s.Confidence {
					continue
				}
				in.Findings = in.Findings[:n-1]
			}
			hit = &Finding{Rule: s.Rule, Method: s.Method, Family: s.Family, Where: s.Where, Route: route}
			in.Findings = append(in.Findings, hit)
		}
		hit.Count++
		hit.LastRef = ref
		hit.Decisive = hit.Decisive || s.Decisive
		if s.Confidence >= hit.Confidence {
			hit.Confidence, hit.Evidence = s.Confidence, s.Evidence
		}
		sort.SliceStable(in.Findings, func(i, j int) bool { return in.Findings[i].Confidence > in.Findings[j].Confidence })
	}
}

// Asset raises or lowers the priority of a part of the application.
type Asset struct {
	Prefix string   `json:"prefix"` // path prefix
	Weight float64  `json:"weight"` // 0.5 (unimportant) to 1.5 (critical)
	CVEs   []string `json:"cves,omitempty"`
}

var stageFactor = map[string]float64{"recon": .55, "probe": .7, "exploit": .9, "impact": 1}

// prioritize computes 0..100 and says why. The formula is deliberately plain:
//
//	severity x certainty x stage x asset, then fixed additions
//
// so an operator can check any number by hand.
func (in *Incident) prioritize(assets []Asset, exploited map[string]bool, sources int) {
	m, _ := core.MethodByID(in.Method)
	in.Stage = m.Stage
	for id := range in.Methods {
		if x, ok := core.MethodByID(id); ok && core.StageRank(x.Stage) > core.StageRank(in.Stage) && in.strongest(id) >= .5 {
			in.Stage = x.Stage
		}
	}
	weight, cve := 1.0, ""
	for route := range in.Routes {
		_, p, _ := strings.Cut(route, " ")
		for _, a := range assets {
			if strings.HasPrefix(p, a.Prefix) {
				weight = max(weight, a.Weight)
				if len(assets) > 0 && a.Weight < 1 && len(in.Routes) == 1 {
					weight = a.Weight
				}
				for _, c := range a.CVEs {
					if cve == "" || exploited[c] {
						cve = c
					}
				}
			}
		}
	}
	base := 100 * float64(m.Severity) / 10 * in.Score * stageFactor[in.Stage] * weight
	in.Why = []string{fmt.Sprintf("%s: severity %d of 10, confidence %.0f%%, %s stage", m.Name, m.Severity, in.Score*100, stageName[in.Stage])}
	if weight != 1 {
		in.Why = append(in.Why, fmt.Sprintf("asset weight %.1f", weight))
	}
	add := func(n float64, why string) {
		base += n
		in.Why = append(in.Why, fmt.Sprintf("%+.0f %s", n, why))
	}
	if cve != "" {
		if exploited[cve] {
			add(15, cve+" is open on this route and listed as exploited (KEV)")
		} else {
			add(8, cve+" is open on this route")
		}
	}
	for _, f := range in.Findings {
		if id, ok := strings.CutPrefix(f.Rule, "known."); ok && f.Confidence >= decide.DenyAt {
			if title := inspect.TitleOf(id); title != "" {
				id += " (" + title + ")"
			}
			add(8, "the request fits "+id)
			break
		}
	}
	if sources >= 3 {
		add(8, fmt.Sprintf("part of an attack from %d sources", sources))
	}
	if in.Session != "" && in.Score >= decide.DenyAt {
		add(5, "uses a logged-in session")
	}
	if in.Trusted && !in.Succeeded {
		add(-10, "established user with a clean history")
	}
	switch in.Panel {
	case "agreed_malicious":
		add(6, "two AI models from different vendors agree it is an attack")
	case "agreed_benign":
		if !in.decisive() && !in.Injection {
			add(-25, "two AI models from different vendors agree it is harmless")
		}
	}
	if in.Succeeded {
		// Damage outranks any opinion.
		base = max(base, 90)
		in.Why = append(in.Why, "the response shows that the attack worked: at least 90")
	}
	in.Priority = int(math.Round(max(0, min(100, base))))
	switch {
	case in.Priority >= 80:
		in.Level = "P1"
	case in.Priority >= 55:
		in.Level = "P2"
	case in.Priority >= 30:
		in.Level = "P3"
	default:
		in.Level = "P4"
	}
}

var stageName = map[string]string{"recon": "reconnaissance", "probe": "probing", "exploit": "exploitation", "impact": "impact"}

func (in *Incident) strongest(method string) float64 {
	best := 0.0
	for _, f := range in.Findings {
		if f.Method == method {
			best = max(best, f.Confidence)
		}
	}
	return best
}

var (
	reDigits = regexp.MustCompile(`\d+`)
	reQuoted = regexp.MustCompile(`'[^']*'|"[^"]*"`)
)

// skeleton reduces a payload to its shape, so that the same tool used from many
// addresses is recognised as one attack.
func skeleton(method, route, evidence string) string {
	s := reQuoted.ReplaceAllString(strings.ToLower(evidence), "Q")
	s = reDigits.ReplaceAllString(s, "N")
	h := sha256.Sum256([]byte(method + "|" + route + "|" + strings.Join(strings.Fields(s), " ")))
	return "C-" + strings.ToUpper(hex.EncodeToString(h[:3]))
}

func (in *Incident) dossier() ai.Dossier {
	d := ai.Dossier{Incident: in.ID, Score: in.Score, Stage: in.Stage, Requests: in.Requests, Refused: in.Refused,
		Minutes: math.Round(in.Last.Sub(in.First).Minutes()*10) / 10, Trusted: in.Trusted, Authenticated: in.Session != "",
		Statuses: in.Statuses, Routes: maskRoutes(in.Routes)}
	for i, f := range in.Findings {
		if i == 12 {
			break
		}
		// The evidence of the incident keeps the addresses that a payload names. What
		// goes to the provider of a model does not have them.
		d.Evidence = append(d.Evidence, ai.Evidence{Rule: f.Rule, Method: f.Method, Family: string(f.Family), Confidence: math.Round(f.Confidence*100) / 100, Where: core.MaskAddresses(core.Redact(f.Where)), Text: core.MaskAddresses(f.Evidence), Count: f.Count})
	}
	return d
}

// maskRoutes copies the names of routes without the addresses in them. Two names
// that become one are added up.
func maskRoutes(routes map[string]int) map[string]int {
	out := make(map[string]int, len(routes))
	for name, n := range routes {
		out[core.MaskAddresses(name)] += n
	}
	return out
}

func (in *Incident) clone() Incident {
	c := *in
	c.Methods, c.Routes, c.Statuses = copyMap(in.Methods), copyMap(in.Routes), copyMap(in.Statuses)
	c.Findings = make([]*Finding, len(in.Findings))
	for i, f := range in.Findings {
		x := *f
		c.Findings[i] = &x
	}
	c.Why, c.Refs = append([]string(nil), in.Why...), append([]string(nil), in.Refs...)
	c.Trail = append([]Step(nil), in.Trail...)
	return c
}

func copyMap(m map[string]int) map[string]int {
	c := make(map[string]int, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}
