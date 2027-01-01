// Package sigma reads detection rules in the Sigma format and matches them
// against normalised events.
//
// It implements the parts of the Sigma specification 2.1 that can be decided on
// a stream of events: detections with all string, number, address, encoding and
// time modifiers, and the correlation types event_count, value_count, temporal
// and temporal_ordered. A rule that uses anything else is refused with an
// error, because a rule that silently does something different is worse than no
// rule.
//
// Two additions live under keys that Sigma does not know, as its specification
// allows: "baseline" for deviations from what is usual, and "tameng" for the
// confidence, the recommended response and the tests of a rule.
package sigma

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/rahuljoshua77/tameng/internal/soc/attack"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

// MaxSource is the largest rule file that is read.
const MaxSource = 256 << 10

// Level is the severity of a finding.
type Level int

// The levels of Sigma.
const (
	Informational Level = iota
	Low
	Medium
	High
	Critical
)

var levels = [...]string{"informational", "low", "medium", "high", "critical"}

func (l Level) String() string { return levels[min(max(l, 0), Critical)] }

// ParseLevel reads the name of a level.
func ParseLevel(s string) (Level, bool) {
	for i, n := range levels {
		if n == s {
			return Level(i), true
		}
	}
	return 0, false
}

// Kind says how a rule comes to its finding.
type Kind string

// The kinds of rules.
const (
	Single      Kind = "single"      // one event is enough
	Correlation Kind = "correlation" // several events within a time
	Baseline    Kind = "baseline"    // something differs from what is usual
)

// Rule is one compiled detection.
type Rule struct {
	ID             string
	Name           string // for references from correlations
	Title          string
	Description    string
	Status         string
	Author         string
	Date           string
	References     []string
	Tags           []string
	FalsePositives []string
	Level          Level
	Kind           Kind
	Log            event.Log // where its events come from

	Confidence float64  // 0 to 1: how often a finding is right
	Entity     []string // fields that tell one finding from another
	Response   []string // what to do about it
	Tests      []Test
	Unknown    []string // keys that mean nothing here; the format allows them
	Quiet      bool     // a building block for other rules, does not alert itself
	Muted      bool     // switched off, but others count what it finds

	Corr *Corr
	Base *Base

	match    matcher
	required []string
	source   []byte
}

// MaxParts is the number of rules that a correlation can use. The engine keeps
// one bit for each of them.
const MaxParts = 64

// Corr is the correlation part of a rule.
type Corr struct {
	Type     string // event_count, value_count, temporal, temporal_ordered
	Rules    []string
	GroupBy  []string
	Aliases  map[string]map[string]string // alias -> rule -> field
	Span     time.Duration
	Fields   []string // value_count
	AtLeast  int
	Generate bool
}

// Base is the baseline part of a rule.
type Base struct {
	Type    string // new_value, volume
	Rules   []string
	Field   string // new_value
	GroupBy []string
	Learn   time.Duration // how long a group is only watched
	Bucket  time.Duration // volume
	Factor  float64       // volume: how many standard deviations
	Minimum int           // volume: less than this is never unusual
}

// Test is an example that belongs to the rule: raw records, and whether the
// rule must fire on them.
type Test struct {
	Name   string              `yaml:"name" json:"name"`
	Format string              `yaml:"format" json:"format,omitempty"`
	Lines  []string            `yaml:"lines" json:"lines,omitempty"`
	Events []map[string]string `yaml:"events" json:"events,omitempty"`
	Repeat int                 `yaml:"repeat" json:"repeat,omitempty"` // {n} in a line becomes the number of the round
	Every  string              `yaml:"every" json:"every,omitempty"`   // time between two records, default 1s
	Fires  bool                `yaml:"fires" json:"fires"`
}

type document struct {
	Title          string         `yaml:"title"`
	ID             string         `yaml:"id"`
	Name           string         `yaml:"name"`
	Status         string         `yaml:"status"`
	Description    string         `yaml:"description"`
	Author         string         `yaml:"author"`
	Date           any            `yaml:"date"`
	References     []string       `yaml:"references"`
	Tags           []string       `yaml:"tags"`
	FalsePositives []string       `yaml:"falsepositives"`
	Level          string         `yaml:"level"`
	Fields         []string       `yaml:"fields"`
	Taxonomy       string         `yaml:"taxonomy"`
	Logsource      map[string]any `yaml:"logsource"`
	Detection      map[string]any `yaml:"detection"`
	Correlation    *struct {
		Type      string                       `yaml:"type"`
		Rules     any                          `yaml:"rules"`
		GroupBy   []string                     `yaml:"group-by"`
		Timespan  string                       `yaml:"timespan"`
		Condition map[string]any               `yaml:"condition"`
		Aliases   map[string]map[string]string `yaml:"aliases"`
		Generate  bool                         `yaml:"generate"`
	} `yaml:"correlation"`
	Baseline *struct {
		Type    string   `yaml:"type"`
		Rules   any      `yaml:"rules"`
		Field   string   `yaml:"field"`
		GroupBy []string `yaml:"group-by"`
		Learn   string   `yaml:"learn"`
		Bucket  string   `yaml:"bucket"`
		Factor  float64  `yaml:"factor"`
		Minimum int      `yaml:"minimum"`
	} `yaml:"baseline"`
	Tameng struct {
		Confidence float64  `yaml:"confidence"`
		Entity     []string `yaml:"entity"`
		Response   []string `yaml:"response"`
		Tests      []Test   `yaml:"tests"`
	} `yaml:"tameng"`
}

// keys lists what may stand in the parts that decide how a rule works. With
// group_by instead of group-by, a rule would count everybody together, and
// nobody would notice.
var keys = map[string][]string{
	"":             {"title", "id", "name", "status", "description", "author", "date", "modified", "references", "related", "license", "tags", "scope", "falsepositives", "level", "fields", "taxonomy", "logsource", "detection", "correlation", "baseline", "tameng"},
	"correlation":  {"type", "rules", "group-by", "timespan", "condition", "aliases", "generate"},
	"baseline":     {"type", "rules", "field", "group-by", "learn", "bucket", "factor", "minimum"},
	"tameng":       {"confidence", "entity", "response", "tests"},
	"tameng.tests": {"name", "format", "lines", "events", "repeat", "every", "fires"},
}

// unknown returns keys of a rule that nobody reads. In the parts that belong to
// Tameng or decide what a rule counts, they are a mistake.
func unknown(doc *yaml.Node) (strange []string, err error) {
	var look func(n *yaml.Node, path string)
	look = func(n *yaml.Node, path string) {
		if n.Kind == yaml.AliasNode {
			n = n.Alias
		}
		if n.Kind == yaml.SequenceNode && path == "tameng.tests" {
			for _, x := range n.Content {
				look(x, path)
			}
			return
		}
		if n.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			full := strings.TrimPrefix(path+"."+k, ".")
			switch {
			case slices.Contains(keys[path], k):
				if keys[full] != nil {
					look(n.Content[i+1], full)
				}
			case k == "<<": // YAML itself reads it
			case path == "":
				strange = append(strange, k)
			case err == nil:
				err = fmt.Errorf("%s is not known; possible are %s", full, strings.Join(keys[path], ", "))
			}
		}
	}
	if len(doc.Content) > 0 {
		look(doc.Content[0], "")
	}
	return strange, err
}

var reID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,79}$`)

// Parse reads all rules of one file. Several documents are separated by "---".
func Parse(src []byte) ([]*Rule, error) {
	if len(src) > MaxSource {
		return nil, fmt.Errorf("the file has %d bytes, more than %d", len(src), MaxSource)
	}
	var out []*Rule
	parts := split(src)
	d := yaml.NewDecoder(bytes.NewReader(src))
	for i := 0; ; i++ {
		var doc document
		var node yaml.Node
		if err := d.Decode(&node); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("document %d is not valid: %w", i+1, err)
		}
		if err := node.Decode(&doc); err != nil {
			return nil, fmt.Errorf("document %d is not valid: %w", i+1, err)
		}
		strange, err := unknown(&node)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cmp.Or(doc.Title, "document "+strconv.Itoa(i+1)), err)
		}
		if doc.Title == "" && doc.ID == "" && doc.Detection == nil && doc.Correlation == nil {
			continue
		}
		r, err := compile(&doc)
		if err != nil {
			name := doc.Title
			if name == "" {
				name = "document " + strconv.Itoa(i+1)
			}
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		// By the line, not by counting: a comment before the first mark or an empty
		// document would give a rule the text of another, or none.
		for _, p := range parts {
			if p.line <= node.Content[0].Line {
				r.source = p.text
			}
		}
		r.Unknown = strange
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, errors.New("the file contains no rule")
	}
	// Within one file, a rule that a correlation refers to is a building block
	// unless the correlation says otherwise.
	for _, c := range out {
		if c.Corr == nil || c.Corr.Generate {
			continue
		}
		for _, r := range out {
			for _, ref := range c.Corr.Rules {
				if ref == r.ID || ref == r.Name {
					r.Quiet = true
				}
			}
		}
	}
	return out, nil
}

// A part is the text between two document marks, and the line where it begins.
type part struct {
	line int
	text []byte
}

// split cuts the file at its document marks so that every rule keeps its text.
func split(src []byte) []part {
	var out []part
	var cur []string
	first := 0
	for i, l := range strings.Split(string(src), "\n") {
		if mark, rest, _ := strings.Cut(strings.TrimRight(l, " \r"), " "); mark == "---" && (rest == "" || strings.HasPrefix(strings.TrimSpace(rest), "#")) {
			if len(cur) > 0 {
				out = append(out, part{first, []byte(strings.Join(cur, "\n") + "\n")})
			}
			cur = nil
			continue
		}
		if len(cur) == 0 {
			if strings.TrimSpace(l) == "" {
				continue
			}
			first = i + 1
		}
		cur = append(cur, l)
	}
	if len(cur) > 0 {
		out = append(out, part{first, []byte(strings.TrimRight(strings.Join(cur, "\n"), "\n") + "\n")})
	}
	return out
}

// Source returns the text of the rule.
func (r *Rule) Source() string { return string(r.source) }

// Required lists the event fields that the rule looks at.
func (r *Rule) Required() []string { return r.required }

func compile(d *document) (*Rule, error) {
	r := &Rule{ID: d.ID, Name: d.Name, Title: strings.TrimSpace(d.Title), Description: strings.TrimSpace(d.Description), Status: d.Status, Author: d.Author, References: d.References, Tags: d.Tags, FalsePositives: d.FalsePositives,
		Confidence: d.Tameng.Confidence, Response: d.Tameng.Response, Tests: d.Tameng.Tests}
	switch v := d.Date.(type) {
	case time.Time:
		r.Date = v.Format("2006-01-02")
	case string:
		r.Date = v
	}
	if r.Title == "" || len(r.Title) > 256 {
		return nil, errors.New("a title of at most 256 characters is needed")
	}
	if !reID.MatchString(r.ID) {
		return nil, fmt.Errorf("the id %q must have 3 to 80 letters, digits, dots, dashes or underscores", r.ID)
	}
	if d.Taxonomy != "" && d.Taxonomy != "sigma" {
		return nil, fmt.Errorf("the taxonomy %s is not supported", d.Taxonomy)
	}
	switch d.Status {
	case "", "stable", "test", "experimental":
	default:
		return nil, fmt.Errorf("a rule with the status %s is not used", d.Status)
	}
	if d.Level == "" {
		d.Level = "medium"
	}
	var ok bool
	if r.Level, ok = ParseLevel(d.Level); !ok {
		return nil, fmt.Errorf("the level %s does not exist", d.Level)
	}
	r.Quiet = r.Level == Informational
	if r.Confidence == 0 {
		// Without a statement, Sigma's level and status are the best guess.
		r.Confidence = [...]float64{.2, .35, .5, .7, .8}[r.Level]
		if d.Status == "experimental" {
			r.Confidence -= .1
		}
	}
	if r.Confidence < .05 || r.Confidence > .99 {
		return nil, errors.New("tameng.confidence must lie between 0.05 and 0.99")
	}
	seen := map[string]bool{}
	need := func(f string) {
		if f != "" && !seen[f] {
			seen[f] = true
			r.required = append(r.required, f)
		}
	}
	n := 0
	for _, x := range []bool{d.Detection != nil, d.Correlation != nil, d.Baseline != nil} {
		if x {
			n++
		}
	}
	if n != 1 {
		return nil, errors.New("exactly one of detection, correlation and baseline is needed")
	}
	switch {
	case d.Detection != nil:
		r.Kind = Single
		for k, v := range d.Logsource {
			s, _ := v.(string)
			s = strings.ToLower(s)
			switch k {
			case "category":
				r.Log.Category = s
			case "product":
				r.Log.Product = s
			case "service":
				r.Log.Service = s
			case "definition":
			default:
				return nil, fmt.Errorf("logsource.%s is not known", k)
			}
		}
		var err error
		if r.match, err = compileDetection(d.Detection, need); err != nil {
			return nil, err
		}
	case d.Correlation != nil:
		r.Kind = Correlation
		c, err := compileCorrelation(d)
		if err != nil {
			return nil, err
		}
		r.Corr = c
		for _, f := range append(append([]string{}, c.GroupBy...), c.Fields...) {
			if _, alias := c.Aliases[f]; !alias {
				need(f)
			}
		}
	case d.Baseline != nil:
		r.Kind = Baseline
		b := &Base{Type: d.Baseline.Type, Rules: list(d.Baseline.Rules), Field: d.Baseline.Field, GroupBy: d.Baseline.GroupBy, Factor: d.Baseline.Factor, Minimum: d.Baseline.Minimum}
		var err error
		if b.Learn, err = span(d.Baseline.Learn, 7*24*time.Hour); err != nil {
			return nil, fmt.Errorf("baseline.learn: %w", err)
		}
		if b.Bucket, err = span(d.Baseline.Bucket, 5*time.Minute); err != nil {
			return nil, fmt.Errorf("baseline.bucket: %w", err)
		}
		if len(b.Rules) == 0 {
			return nil, errors.New("baseline.rules must name the rules that select the events")
		}
		if len(b.GroupBy) == 0 {
			return nil, errors.New("baseline.group-by is needed")
		}
		switch b.Type {
		case "new_value":
			if b.Field == "" {
				return nil, errors.New("baseline.field is needed for new_value")
			}
		case "volume":
			if b.Factor == 0 {
				b.Factor = 6
			}
			if b.Minimum == 0 {
				b.Minimum = 50
			}
			if b.Factor < 2 || b.Minimum < 1 || b.Bucket < 10*time.Second || b.Bucket > time.Hour {
				return nil, errors.New("baseline: factor must be at least 2, minimum at least 1, and bucket between 10s and 1h")
			}
		default:
			return nil, fmt.Errorf("the baseline type %q does not exist, use new_value or volume", b.Type)
		}
		r.Base = b
		for _, f := range append(append([]string{}, b.GroupBy...), b.Field) {
			need(f)
		}
	}
	r.Entity = d.Tameng.Entity
	if len(r.Entity) == 0 {
		switch r.Kind {
		case Correlation:
			r.Entity = r.Corr.GroupBy
		case Baseline:
			r.Entity = r.Base.GroupBy
		}
	}
	for _, f := range r.Entity {
		need(f)
	}
	sort.Strings(r.required)
	for i := range r.Tests {
		t := &r.Tests[i]
		if len(t.Lines) == 0 && len(t.Events) == 0 {
			return nil, fmt.Errorf("the test %q has neither lines nor events", t.Name)
		}
		if t.Repeat < 0 || t.Repeat > 5000 {
			return nil, fmt.Errorf("the test %q must repeat at most 5000 times", t.Name)
		}
		if _, err := time.ParseDuration(t.Every); t.Every != "" && err != nil {
			return nil, fmt.Errorf("the test %q: %w", t.Name, err)
		}
	}
	return r, nil
}

func compileCorrelation(d *document) (*Corr, error) {
	x := d.Correlation
	c := &Corr{Type: x.Type, Rules: list(x.Rules), GroupBy: x.GroupBy, Aliases: x.Aliases, Generate: x.Generate}
	if len(c.Rules) == 0 {
		return nil, errors.New("correlation.rules is needed")
	}
	if len(c.Rules) > MaxParts {
		return nil, fmt.Errorf("a correlation can use %d rules at most, not %d; join some of them in a correlation of their own", MaxParts, len(c.Rules))
	}
	var err error
	if c.Span, err = span(x.Timespan, 0); err != nil || c.Span <= 0 {
		return nil, fmt.Errorf("correlation.timespan must look like 5m, 1h or 1d")
	}
	if c.Span > 7*24*time.Hour {
		return nil, errors.New("correlation.timespan can be at most 7d, because the events are kept in memory")
	}
	for k, v := range x.Condition {
		switch k {
		case "gte", "gt":
			n, ok := number(v)
			if !ok || n != float64(int(n)) {
				return nil, fmt.Errorf("correlation.condition.%s must be a whole number", k)
			}
			c.AtLeast = int(n)
			if k == "gt" {
				c.AtLeast++
			}
		case "field":
			if c.Fields = list(v); len(c.Fields) == 0 {
				return nil, errors.New("correlation.condition.field must name one or more fields")
			}
		case "lt", "lte", "eq", "neq":
			return nil, fmt.Errorf("the condition %s cannot be decided while events are still arriving; use gte or gt", k)
		default:
			return nil, fmt.Errorf("correlation.condition.%s is not known", k)
		}
	}
	switch c.Type {
	case "event_count":
		if c.AtLeast < 1 {
			return nil, errors.New("event_count needs a condition such as gte: 10")
		}
	case "value_count":
		if c.AtLeast < 1 || len(c.Fields) == 0 {
			return nil, errors.New("value_count needs a condition with field and gte")
		}
	case "temporal", "temporal_ordered":
		if len(c.Rules) < 2 {
			return nil, fmt.Errorf("%s needs at least two rules", c.Type)
		}
		if c.AtLeast == 0 {
			c.AtLeast = len(c.Rules)
		}
		if c.AtLeast > len(c.Rules) || c.Type == "temporal_ordered" && c.AtLeast != len(c.Rules) {
			return nil, fmt.Errorf("%s cannot ask for %d of %d rules", c.Type, c.AtLeast, len(c.Rules))
		}
	default:
		return nil, fmt.Errorf("the correlation type %q is not supported", c.Type)
	}
	if c.AtLeast > 100000 {
		return nil, errors.New("a correlation can count to at most 100000")
	}
	for alias, m := range c.Aliases {
		for ref := range m {
			if !contains(c.Rules, ref) {
				return nil, fmt.Errorf("the alias %s names the rule %s, which the correlation does not use", alias, ref)
			}
		}
	}
	return c, nil
}

// Field returns the event field that a name of a correlation means for one of
// its rules.
func (c *Corr) Field(name string, r *Rule) string {
	if m, ok := c.Aliases[name]; ok {
		if f := m[r.ID]; f != "" {
			return f
		}
		return m[r.Name]
	}
	return name
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func list(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			out = append(out, fmt.Sprint(x))
		}
		return out
	}
	return nil
}

func number(v any) (float64, bool) {
	switch v := v.(type) {
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case uint64:
		return float64(v), true
	case float64:
		return v, true
	case string:
		f, err := strconv.ParseFloat(v, 64)
		return f, err == nil
	}
	return 0, false
}

const longest = 366 * 24 * time.Hour

var reSpan = regexp.MustCompile(`^(\d{1,6})([smhdw])$`)

func span(s string, otherwise time.Duration) (time.Duration, error) {
	if s == "" {
		return otherwise, nil
	}
	m := reSpan.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("%q is not a time such as 30s, 5m, 1h or 7d", s)
	}
	n, _ := strconv.Atoi(m[1])
	unit := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}[m[2]]
	if time.Duration(n) > longest/unit {
		return 0, fmt.Errorf("%q is longer than a year", s)
	}
	return time.Duration(n) * unit, nil
}

// Techniques returns the ATT&CK techniques and tactics among the tags, by their
// present identifiers. Rules of others may still use withdrawn ones.
func (r *Rule) Techniques() (techniques, tactics []string) {
	var names []string
	for _, t := range r.Tags {
		t, ok := strings.CutPrefix(strings.ToLower(t), "attack.")
		switch {
		case !ok:
		case len(t) > 1 && t[0] == 't' && t[1] >= '0' && t[1] <= '9':
			id := strings.ToUpper(t)
			if x, ok := attack.Find(id); ok {
				id = x.ID
			}
			if !slices.Contains(techniques, id) {
				techniques = append(techniques, id)
			}
		case len(t) > 1 && (t[0] == 'g' || t[0] == 's') && t[1] >= '0' && t[1] <= '9': // groups and software
		default:
			names = append(names, t)
		}
	}
	for _, n := range names {
		for _, t := range attack.Tactic(n, techniques) {
			if !slices.Contains(tactics, t) {
				tactics = append(tactics, t)
			}
		}
	}
	return techniques, tactics
}
