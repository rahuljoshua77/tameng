package parse

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

// Custom is a decoder that an operator describes in YAML:
//
//	name: my-app
//	pattern: '^(?P<time>\S+) login (?P<result>ok|bad) user=(?P<user__name>\S+) ip=(?P<source__ip>\S+)$'
//	time: time
//	dataset: my-app.auth
//	category: authentication
//	action: login
//	outcome: {field: result, success: [ok], failure: [bad]}
//	log: {category: authentication, service: my-app}
//	fields: {network.protocol: http}
//	sample: '2026-12-27T08:00:00Z login bad user=alice ip=203.0.113.9'
//
// Two underscores in the name of a group stand for a dot.
type Custom struct {
	Name     string            `yaml:"name" json:"name"`
	About    string            `yaml:"about" json:"about"`
	Pattern  string            `yaml:"pattern" json:"pattern"`
	Auto     bool              `yaml:"auto" json:"auto"` // try it on records without a named format
	Time     string            `yaml:"time" json:"time"`
	Layout   string            `yaml:"layout" json:"layout"` // Go layout, only for unusual times
	Dataset  string            `yaml:"dataset" json:"dataset"`
	Category string            `yaml:"category" json:"category"`
	Action   string            `yaml:"action" json:"action"`
	Outcome  customOutcome     `yaml:"outcome" json:"outcome"`
	Log      customLog         `yaml:"log" json:"log"`
	Fields   map[string]string `yaml:"fields" json:"fields"`
	Sample   string            `yaml:"sample" json:"sample"`

	re *regexp.Regexp
}

type customLog struct {
	Category string `yaml:"category" json:"category"`
	Product  string `yaml:"product" json:"product"`
	Service  string `yaml:"service" json:"service"`
}

type customOutcome struct {
	Field   string   `yaml:"field" json:"field"`
	Success []string `yaml:"success" json:"success"`
	Failure []string `yaml:"failure" json:"failure"`
}

var reName = regexp.MustCompile(`^[a-z][a-z0-9-]{2,40}$`)

// LoadCustom reads and checks one decoder.
func LoadCustom(src []byte) (*Custom, error) {
	var c Custom
	d := yaml.NewDecoder(strings.NewReader(string(src)))
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil {
		return nil, fmt.Errorf("the decoder is not valid YAML: %w", err)
	}
	if !reName.MatchString(c.Name) {
		return nil, errors.New("name must have 3 to 41 lower-case letters, digits or dashes")
	}
	if Known(c.Name) {
		return nil, fmt.Errorf("%s is the name of a built-in decoder", c.Name)
	}
	if len(c.Pattern) < 8 || len(c.Pattern) > 4000 {
		return nil, errors.New("pattern must have 8 to 4000 characters")
	}
	var err error
	if c.re, err = regexp.Compile(c.Pattern); err != nil {
		return nil, fmt.Errorf("pattern: %w", err)
	}
	if c.Auto && !strings.HasPrefix(c.Pattern, "^") {
		return nil, errors.New("a decoder that is tried automatically must have a pattern that begins with ^")
	}
	if c.Dataset == "" {
		c.Dataset = "custom." + c.Name
	}
	if c.Category == "" {
		c.Category = event.Other
	}
	for _, g := range []string{c.Time, c.Outcome.Field} {
		if g != "" && c.re.SubexpIndex(strings.ReplaceAll(g, ".", "__")) < 0 {
			return nil, fmt.Errorf("the pattern has no group %q", g)
		}
	}
	if c.Sample == "" {
		return nil, errors.New("a sample is needed, so that the decoder can be tested")
	}
	if _, ok := c.read(&Input{Data: c.Sample}); !ok {
		return nil, errors.New("the pattern does not fit the sample")
	}
	return &c, nil
}

func zone(in *Input) *time.Location {
	if in.Zone == nil {
		return time.UTC
	}
	return in.Zone
}

func layout(format, value string, in *Input) time.Time {
	t, _ := time.ParseInLocation(format, value, zone(in))
	return t
}

func (c *Custom) read(in *Input) (*event.Event, bool) {
	m := c.re.FindStringSubmatch(in.Data)
	if m == nil {
		return nil, false
	}
	e := &event.Event{Dataset: c.Dataset, Category: c.Category, Action: c.Action, Message: in.Data, Log: event.Log(c.Log)}
	for i, g := range c.re.SubexpNames() {
		if g == "" {
			continue
		}
		name := strings.ReplaceAll(g, "__", ".")
		switch {
		case name == c.Time:
			if c.Layout != "" {
				e.Time = layout(c.Layout, m[i], in)
			} else {
				e.Time = when(m[i], zone(in))
			}
		case name == "host.name":
			e.Host = m[i]
		default:
			e.Set(name, m[i])
		}
	}
	for k, v := range c.Fields {
		e.Set(k, v)
	}
	if f := c.Outcome.Field; f != "" {
		v := e.Get(f)
		for _, s := range c.Outcome.Success {
			if strings.EqualFold(s, v) {
				e.Outcome = "success"
			}
		}
		for _, s := range c.Outcome.Failure {
			if strings.EqualFold(s, v) {
				e.Outcome = "failure"
			}
		}
	}
	return e, true
}
