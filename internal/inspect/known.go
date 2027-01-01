package inspect

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// A Known rule describes the request that exploits one published vulnerability,
// or whatever else an operator wants to refuse. The built-in ones are in
// known.json; an operator's own file has the same format.
type Known struct {
	ID         string      `json:"id"`
	Title      string      `json:"title"`
	Method     string      `json:"method,omitempty"`     // attack method, "nday" when empty
	Confidence float64     `json:"confidence,omitempty"` // 0.85 when empty; from 0.75 the request is refused, from 0.9 the visitor is blocked
	When       []Condition `json:"when,omitempty"`       // all of them must hold
	Limit      *Limit      `json:"limit,omitempty"`      // the rule only speaks above this rate
	Off        bool        `json:"off,omitempty"`        // switches off the built-in rule with this id
}

// A Limit turns a rule into a rate limit for the requests it describes. Each
// match is counted for the visitor, and the rule speaks only once there were more
// than Max matches within the window.
type Limit struct {
	Max int    `json:"max"`          // matching requests that are allowed within the window
	Per string `json:"per"`          // the window, from "1s" to "24h"
	By  string `json:"by,omitempty"` // who is counted: "client" (default), "address" or "value"
	Of  string `json:"of,omitempty"` // with "value": the field whose values are counted, whoever sends them

	window time.Duration
}

// A Condition holds when one value of the request fits everything it says.
type Condition struct {
	In    string `json:"in"`              // method, path, query, header, cookie, body, file or any
	Name  string `json:"name,omitempty"`  // exact name of the field, or ".end" for the last part of a nested one
	Names string `json:"names,omitempty"` // regular expression for the name
	Match string `json:"match,omitempty"` // regular expression for the value; without it the field only has to be there

	names, match   *regexp.Regexp
	nameNeed, need *need
	least          int // a match has at least this many characters
}

//go:embed known.json
var knownJSON []byte

// BuiltIn returns the rules that come with this version.
var BuiltIn = sync.OnceValue(func() []Known {
	var out []Known
	if err := json.Unmarshal(knownJSON, &out); err != nil {
		panic("known.json: " + err.Error())
	}
	for i := range out {
		if err := out[i].compile(); err != nil {
			panic("known.json: " + err.Error())
		}
	}
	return out
})

// TitleOf explains a built-in rule, or returns "".
func TitleOf(id string) string {
	for i := range BuiltIn() {
		if k := &BuiltIn()[i]; k.ID == id {
			return k.Title
		}
	}
	return ""
}

var knownPlaces = []string{"method", "path", "query", "header", "cookie", "body", "file", "any"}

func (k *Known) compile() error {
	bad := func(f string, a ...any) error { return fmt.Errorf("%s: %s", k.ID, fmt.Sprintf(f, a...)) }
	if !reRuleID.MatchString(k.ID) {
		return fmt.Errorf("id %q: use 3 to 60 letters, digits, dots, dashes or underscores", k.ID)
	}
	if k.Off {
		if len(k.When) > 0 || k.Limit != nil {
			return bad(`"off" removes a built-in rule and has no conditions`)
		}
		return nil
	}
	if k.Limit != nil {
		if err := k.Limit.compile(); err != nil {
			return bad("limit: %v", err)
		}
		if k.Limit.By == "value" && k.Confidence >= .9 {
			return bad(`a limit by "value" cannot block: it would hit whoever comes next, and that may be the owner of the value. Use a confidence below 0.9`)
		}
	}
	if strings.TrimSpace(k.Title) == "" {
		return bad("say in the title what the rule is for")
	}
	if k.Method == "" {
		k.Method = "nday"
		if k.Limit != nil {
			k.Method = "rate-burst"
		}
	}
	if _, ok := core.MethodByID(k.Method); !ok {
		return bad("unknown method %q, see docs/attack-map.md", k.Method)
	}
	if k.Confidence == 0 {
		k.Confidence = .85
	}
	if k.Confidence < .35 || k.Confidence > .97 {
		return bad("confidence must be between 0.35 and 0.97")
	}
	if len(k.When) == 0 || len(k.When) > 8 {
		return bad("needs 1 to 8 conditions")
	}
	narrow := false
	for i := range k.When {
		c := &k.When[i]
		if !slices.Contains(knownPlaces, c.In) {
			return bad("%q is not a place, use one of: %s", c.In, strings.Join(knownPlaces, ", "))
		}
		if c.Name != "" && c.Names != "" {
			return bad("use either name or names")
		}
		if (c.In == "path" || c.In == "method" || c.In == "file") && (c.Name != "" || c.Names != "" || c.Match == "") {
			return bad("a condition on the %s takes match and no name", c.In)
		}
		if c.Name == "" && c.Names == "" && c.Match == "" {
			return bad("a condition needs a name or a pattern")
		}
		c.Name = strings.ToLower(c.Name)
		var err error
		if c.names, c.nameNeed, err = expression(c.Names); err != nil {
			return bad("names: %v", err)
		}
		if c.match, c.need, err = expression(c.Match); err != nil {
			return bad("match: %v", err)
		}
		c.least = fixed(c.Match)
		narrow = narrow || c.In != "method" && (len(c.Name) >= 3 || fixed(c.Names) >= 3 || fixed(c.Match) >= 3)
	}
	// The cheapest and most telling conditions first.
	slices.SortStableFunc(k.When, func(a, b Condition) int { return order(a) - order(b) })
	if !narrow {
		return bad("too general: a condition other than the HTTP method needs at least three fixed characters")
	}
	return nil
}

func order(c Condition) int {
	switch {
	case c.In == "path":
		return 0
	case c.In == "method":
		return 1
	case c.Name != "" || c.Names != "":
		return 2
	}
	return 3
}

var reRuleID = rx(`^[A-Za-z0-9][\w.-]{2,59}$`)

func expression(s string) (*regexp.Regexp, *need, error) {
	if s == "" {
		return nil, nil, nil
	}
	if len(s) > 500 {
		return nil, nil, errors.New("longer than 500 characters")
	}
	if strings.ToLower(s) != s && !strings.Contains(s, `\`) {
		return nil, nil, errors.New("values are compared in lower case, so write the pattern in lower case")
	}
	re, err := regexp.Compile(s)
	if err != nil {
		return nil, nil, err
	}
	return re, needOf(s), nil
}

// fixed is the number of literal characters that every match contains.
func fixed(expr string) int {
	if expr == "" {
		return 0
	}
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return 0
	}
	return Literal(tree)
}

// Literal is the number of literal characters that every match must contain.
func Literal(r *syntax.Regexp) (n int) {
	switch r.Op {
	case syntax.OpLiteral:
		return len(r.Rune)
	case syntax.OpConcat, syntax.OpCapture, syntax.OpPlus:
		for _, s := range r.Sub {
			n += Literal(s)
		}
	case syntax.OpRepeat:
		return r.Min * Literal(r.Sub[0])
	case syntax.OpAlternate:
		n = Literal(r.Sub[0])
		for _, s := range r.Sub[1:] {
			n = min(n, Literal(s))
		}
	}
	return n
}

// ParseKnown reads an operator's rules. The whole file is refused when one rule
// is wrong, because a rule that is silently missing is worse than an old file.
func ParseKnown(raw []byte) ([]Known, error) {
	var out []Known
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("a list of rules is expected: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("there is more behind the list of rules; put all rules into one list")
	}
	if len(out) > 2000 {
		return nil, errors.New("more than 2000 rules")
	}
	seen := map[string]bool{}
	var errs []error
	for i := range out {
		if err := out[i].compile(); err != nil {
			errs = append(errs, err)
		} else if seen[out[i].ID] {
			errs = append(errs, fmt.Errorf("%s: the id is used twice", out[i].ID))
		}
		seen[out[i].ID] = true
	}
	return out, errors.Join(errs...)
}

// Merge puts an operator's rules over the built-in ones. A rule with the id of a
// built-in one replaces it.
func Merge(own []Known) []Known {
	replaced := map[string]bool{}
	out := []Known{}
	for _, k := range own {
		replaced[k.ID] = true
		if !k.Off {
			out = append(out, k)
		}
	}
	for _, k := range BuiltIn() {
		if !replaced[k.ID] {
			out = append(out, k)
		}
	}
	return out
}

// FitsText reports whether the rule would act on an ordinary text, whatever the
// place it comes from. Rules with a condition on the path or on the name of a
// field say enough about where they apply.
func (k *Known) FitsText(text string) bool {
	text = strings.ToLower(text)
	for i := range k.When {
		c := &k.When[i]
		if c.In == "path" || c.In == "file" || c.Name != "" || c.Names != "" {
			return false
		}
		if c.In != "method" && !c.match.MatchString(text) {
			return false
		}
	}
	return !k.Off
}

// A RuleSet is a list of rules that is ready for use.
type RuleSet struct {
	List  []Known
	words *lexicon
	needs []*need // what a request must contain for each rule
}

// Compile prepares rules that ParseKnown, Merge or BuiltIn returned.
func Compile(rules []Known) *RuleSet {
	s := &RuleSet{List: rules}
	var b lexiconBuilder
	for i := range rules {
		all := &need{}
		for j := range rules[i].When {
			c := &rules[i].When[j]
			if c.In == "method" {
				continue
			}
			if c.Name != "" {
				all.all = append(all.all, &need{word: strings.TrimPrefix(c.Name, ".")})
			}
			// Copies: the conditions keep their own for rules used one by one.
			for _, n := range []*need{needOfAny(c.Names), needOfAny(c.Match)} {
				if n != nil {
					all.all = append(all.all, n)
				}
			}
		}
		slices.SortStableFunc(all.all, func(a, b *need) int { return b.weight() - a.weight() })
		if len(all.all) == 0 {
			all = nil
		}
		b.add(i, all)
		s.needs = append(s.needs, all)
	}
	s.words = b.build(len(rules))
	return s
}

func needOfAny(expr string) *need {
	if expr == "" {
		return nil
	}
	return needOf(expr)
}

// Attacks reports which of the rules fit a request. A rule with a limit needs to
// know who sent the request, so it is left out here; see AttacksBy.
func (s *RuleSet) Attacks(q *Request) []core.Signal { return s.attacks(q, nil) }

// AttacksBy is Attacks with the rate limits. Every request that fits a rule with
// a limit is counted for the client, or for the address when the rule says so,
// and the rule speaks once the count is over the limit. An empty client is not
// counted at all.
func (s *RuleSet) AttacksBy(q *Request, l *Limiter, client, address string) []core.Signal {
	if l == nil || client == "" {
		return s.attacks(q, nil)
	}
	return s.attacks(q, func(k *Known) (n int, wait time.Duration, over bool) {
		switch k.Limit.By {
		case "address":
			return l.Hit(k.ID, address, k.Limit)
		case "value":
			for _, v := range k.Limit.values(q) {
				if m, w, o := l.Hit(k.ID, l.hash(v), k.Limit); m >= n {
					n, wait, over = m, max(wait, w), over || o
				}
			}
			return n, wait, over
		}
		return l.Hit(k.ID, client, k.Limit)
	})
}

func (s *RuleSet) attacks(q *Request, count func(*Known) (n int, wait time.Duration, over bool)) (out []core.Signal) {
	v := view{q: q, raw: lowerPath(q.RawPath)}
	// First the words of all rules in the whole request at once. Hardly any
	// ordinary request contains the words of a rule.
	seen := scan{may: s.words.always}
	for _, text := range v.everything() {
		s.words.more(&seen, text)
	}
	for i := range s.List {
		if !seen.may.has(i) || !s.needs[i].in(&seen) {
			continue
		}
		k := &s.List[i]
		where, ev := "", ""
		for j := range k.When {
			w, e, ok := k.When[j].holds(&v)
			if !ok {
				where = ""
				break
			}
			// The last field is the most specific one to show.
			if where == "" || w != "path:" && w != "method" {
				where, ev = w, e
			}
		}
		if where == "" {
			continue
		}
		sig := core.Signal{Rule: "known." + k.ID, Method: k.Method, Family: core.FamSignature, Confidence: k.Confidence,
			Decisive: k.Confidence >= .9, Where: where, Evidence: core.Evidence(ev)}
		if k.Limit != nil {
			if count == nil {
				continue
			}
			n, wait, over := count(k)
			if !over {
				continue
			}
			// A rate says nothing about what the request contains.
			sig.Family, sig.Retry = core.FamBehaviour, max(1, int(wait.Round(time.Second)/time.Second))
			sig.Evidence = core.Evidence(fmt.Sprintf("%d requests within %s, the limit is %d", n, k.Limit.Per, k.Limit.Max))
		}
		out = append(out, sig)
	}
	return out
}

// A view is what the rules look at. Its parts are made when the first rule
// needs them, and then serve all others.
type view struct {
	q       *Request
	raw     string // the path in lower case, decoded but not cleaned
	headers []reading
	names   string // the names of all fields and headers, one in each line
}

type reading struct {
	name  string
	lower string // the name in lower case
	texts []string
}

func (v *view) head() []reading {
	if v.headers == nil {
		v.headers = make([]reading, 0, len(v.q.Header))
		for name, values := range v.q.Header {
			if name == "Cookie" {
				continue
			}
			r := reading{name: name, lower: strings.ToLower(name)}
			for _, s := range values {
				r.texts = append(r.texts, headerReadings(name, s)...)
			}
			v.headers = append(v.headers, r)
		}
	}
	return v.headers
}

// everything returns all texts that a condition can look at.
func (v *view) everything() []string {
	out := make([]string, 0, 2*len(v.q.Fields)+2*len(v.q.Header)+3)
	out = append(out, v.q.Path, v.raw, v.allNames())
	for _, h := range v.head() {
		out = append(out, h.texts...)
	}
	for i := range v.q.Fields {
		f := &v.q.Fields[i]
		if f.In == "file" {
			continue // its name is among the names
		}
		out = append(out, f.Norm.Lower)
		if f.Norm.B64 != "" {
			out = append(out, strings.ToLower(f.Norm.B64))
		}
	}
	return out
}

// allNames lets a rule find out at once that no field has the name it wants.
func (v *view) allNames() string {
	if v.names == "" {
		var b strings.Builder
		for i := range v.q.Fields {
			b.WriteString(v.q.Fields[i].Name)
			b.WriteByte('\n')
		}
		for name := range v.q.Header {
			b.WriteString(name)
			b.WriteByte('\n')
		}
		b.WriteByte('\n')
		v.names = strings.ToLower(b.String())
	}
	return v.names
}

func lowerPath(raw string) string {
	s := raw
	for range 3 {
		d := decodePercent(s)
		if d == s {
			break
		}
		s = d
	}
	return strings.ToLower(s)
}

// headerReadings returns a header as it is, decoded, and with the user name and
// password of a Basic login readable.
func headerReadings(name, v string) []string {
	out := []string{strings.ToLower(v)}
	if strings.Contains(v, "%") {
		out = append(out, strings.ToLower(decodePercent(v)))
	}
	if name != "Authorization" {
		return out
	}
	scheme, rest, two := strings.Cut(v, " ")
	if !two {
		scheme, rest = "basic", v
	}
	if strings.EqualFold(scheme, "basic") {
		if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest)); err == nil && len(raw) > 0 {
			out = append(out, strings.ToLower(string(raw)))
		}
	}
	return out
}

func (c *Condition) fits(s string) bool {
	return c.match == nil || len(s) >= c.least && c.need.met(s) && c.match.MatchString(s)
}

// named reports whether a name in lower case is the one the condition wants.
func (c *Condition) named(name string) bool {
	switch {
	case c.names != nil:
		return c.nameNeed.met(name) && c.names.MatchString(name)
	case strings.HasPrefix(c.Name, "."):
		return name == c.Name[1:] || strings.HasSuffix(name, c.Name)
	case c.Name != "":
		return name == c.Name
	}
	return true
}

func (c *Condition) holds(v *view) (where, evidence string, ok bool) {
	q := v.q
	switch c.In {
	case "method":
		m := strings.ToLower(q.Method)
		return "method", m, c.match.MatchString(m)
	case "path":
		// Cleaning the path removes what some exploits consist of.
		if c.fits(q.Path) {
			return "path:", q.Path, true
		}
		return "path:", v.raw, v.raw != q.Path && c.fits(v.raw)
	case "file":
		for i := range q.Fields {
			if f := &q.Fields[i]; f.In == "file" {
				if n := strings.ToLower(f.Name); c.fits(n) {
					return f.Where(), n, true
				}
			}
		}
		return "", "", false
	}
	if c.Name != "" && !strings.Contains(v.allNames(), strings.TrimPrefix(c.Name, ".")) || c.names != nil && !c.nameNeed.met(v.allNames()) {
		return "", "", false
	}
	if c.In == "header" || c.In == "any" {
		// Not the fields: they leave out headers such as Accept.
		for _, h := range v.head() {
			if !c.named(h.lower) {
				continue
			}
			for _, s := range h.texts {
				if c.fits(s) {
					return "header:" + h.name, s, true
				}
			}
		}
		if c.In == "header" {
			return "", "", false
		}
	}
	for i := range q.Fields {
		f := &q.Fields[i]
		if f.In != c.In && (c.In != "any" || f.In == "path" || f.In == "header" || f.In == "file") {
			continue
		}
		if (c.Name != "" || c.names != nil) && !c.named(strings.ToLower(f.Name)) {
			continue
		}
		if c.match == nil {
			return f.Where(), f.Name, true
		}
		if c.fits(f.Norm.Lower) {
			return f.Where(), c.match.FindString(f.Norm.Lower), true
		}
		if f.Norm.B64 != "" {
			if s := strings.ToLower(f.Norm.B64); c.fits(s) {
				return f.Where() + " (base64)", c.match.FindString(s), true
			}
		}
	}
	return "", "", false
}
