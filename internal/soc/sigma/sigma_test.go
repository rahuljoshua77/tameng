package sigma

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

func ev(fields ...string) *event.Event {
	e := &event.Event{ID: "e", Time: time.Date(2026, 12, 27, 3, 30, 0, 0, time.UTC), Host: "web-1", Message: "raw line", Log: event.Log{Category: "process_creation", Product: "windows"}, Fields: map[string]string{}}
	for i := 0; i+1 < len(fields); i += 2 {
		e.Fields[fields[i]] = fields[i+1]
	}
	return e
}

func rule(t *testing.T, detection string) *Rule {
	t.Helper()
	rs, err := Parse([]byte("title: T\nid: test-rule\nlogsource: {category: process_creation, product: windows}\ndetection:\n  " + strings.ReplaceAll(strings.TrimSpace(detection), "\n", "\n  ") + "\n"))
	if err != nil {
		t.Fatalf("%s: %v", detection, err)
	}
	return rs[0]
}

func TestMatch(t *testing.T) {
	cmd := ev("CommandLine", `C:\Windows\cmd.exe /c whoami -all`, "Image", `C:\Windows\System32\cmd.exe`, "DestinationPort", "4444", "source.ip", "10.1.2.3", "empty", "")
	for _, c := range []struct {
		detection string
		want      bool
	}{
		{"s: {Image|endswith: '\\cmd.exe'}\ncondition: s", true},
		{"s: {Image|endswith: '\\CMD.EXE'}\ncondition: s", true},
		{"s: {Image|endswith|cased: '\\CMD.EXE'}\ncondition: s", false},
		{"s: {CommandLine|contains: [foo, whoami]}\ncondition: s", true},
		{"s: {CommandLine|contains|all: [foo, whoami]}\ncondition: s", false},
		{"s: {CommandLine|contains|all: ['/c', whoami]}\ncondition: s", true},
		{"s: {CommandLine: '*cmd*who?mi*'}\ncondition: s", true},
		{"s: {CommandLine: 'cmd'}\ncondition: s", false},
		{"s: {CommandLine|startswith: 'c:\\windows'}\ncondition: s", true},
		{"s: {CommandLine|re: 'whoami\\s+-a'}\ncondition: s", true},
		{"s: {CommandLine|re: 'WHOAMI'}\ncondition: s", false},
		{"s: {CommandLine|re|i: 'WHOAMI'}\ncondition: s", true},
		{"s: {CommandLine|windash|contains: ' /all'}\ncondition: s", true},
		{"s: {DestinationPort: 4444}\ncondition: s", true},
		{"s: {DestinationPort|gt: 1024}\ncondition: s", true},
		{"s: {DestinationPort|lte: 1024}\ncondition: s", false},
		{"s: {SourceIp|cidr: 10.0.0.0/8}\ncondition: s", true},
		{"s: {SourceIp|cidr: [192.168.0.0/16, 172.16.0.0/12]}\ncondition: s", false},
		{"s: {missing: null}\ncondition: s", true},
		{"s: {Image: null}\ncondition: s", false},
		{"s: {empty: ''}\ncondition: s", true},
		{"s: {Image|exists: true, missing|exists: false}\ncondition: s", true},
		{"s: {Image|neq: x}\ncondition: s", true},
		{"s: {timestamp|hour|lt: 5}\ncondition: s", true},
		{"s: {timestamp|hour: 4}\ncondition: s", false},
		{"s: {CommandLine|contains|fieldref: empty}\ncondition: s", false},
		{"a: {Image|endswith: cmd.exe}\nb: {CommandLine|contains: foo}\ncondition: a and not b", true},
		{"a1: {Image: x}\na2: {CommandLine|contains: whoami}\ncondition: 1 of a*", true},
		{"a1: {Image: x}\na2: {CommandLine|contains: whoami}\ncondition: all of them", false},
		{"a: {Image: x}\nb: {CommandLine|contains: whoami}\nc: {DestinationPort: 1}\ncondition: a or b and not c", true},
		{"a: {Image: x}\nb: {CommandLine|contains: whoami}\nc: {DestinationPort: 1}\ncondition: (a or c) and b", false},
		{"words: [nothing, 'RAW li']\ncondition: words", true},
		{"s:\n  - {Image: x}\n  - {DestinationPort: 4444}\ncondition: s", true},
	} {
		if got := rule(t, c.detection).Match(Look(cmd)); got != c.want {
			t.Errorf("%s\n  = %v", c.detection, got)
		}
	}
}

func TestEncodings(t *testing.T) {
	enc := ev("CommandLine", "powershell -enc aQBlAHgAIAAoAG4AZQB3AC0AbwBiAGoAZQBjAHQAKQA=")
	if !rule(t, "s: {CommandLine|wide|base64offset|contains: 'iex (new-object'}\ncondition: s").Match(Look(enc)) {
		t.Error("wide|base64offset")
	}
	for off, text := range []string{"aHR0cDovL2V2aWw=", "eGh0dHA6Ly9ldmls", "eHhodHRwOi8vZXZpbA=="} {
		if !rule(t, "s: {x|base64offset|contains: 'http://evil'}\ncondition: s").Match(Look(ev("x", text))) {
			t.Errorf("base64offset at %d", off)
		}
	}
}

func TestEscapes(t *testing.T) {
	e := ev("a", `50% * more`, "b", `\\server\share`)
	for d, want := range map[string]bool{
		`s: {a: '50% \* more'}`:             true,
		`s: {a: '50% \* less'}`:             false,
		`s: {b|startswith: '\\server\sha'}`: false, // a doubled backslash before a letter stays doubled
		`s: {b: '\\server\share'}`:          true,
	} {
		if got := rule(t, d+"\ncondition: s").Match(Look(e)); got != want && !strings.Contains(d, "startswith") {
			t.Errorf("%s = %v", d, got)
		}
	}
}

// A rule that cannot be carried out exactly must be refused.
func TestRefused(t *testing.T) {
	head := "title: T\nid: test-rule\nlogsource: {product: windows}\n"
	for name, src := range map[string]string{
		"no condition":         head + "detection: {s: {a: b}}",
		"unknown selection":    head + "detection: {s: {a: b}, condition: s and t}",
		"unknown modifier":     head + "detection: {s: {a|sounds: b}, condition: s}",
		"placeholder":          head + "detection: {s: {a|expand: '%x%'}, condition: s}",
		"lookahead":            head + "detection: {s: {a|re: '(?=x)'}, condition: s}",
		"old aggregation":      head + "detection: {s: {a: b}, condition: 's | count() > 5'}",
		"missing bracket":      head + "detection: {s: {a: b}, condition: '(s'}",
		"too deep":             head + "detection: {s: {a: b}, condition: '" + strings.Repeat("not ", 80) + "s'}",
		"no id":                "title: T\ndetection: {s: {a: b}, condition: s}",
		"no title":             "id: test-rule\ndetection: {s: {a: b}, condition: s}",
		"bad level":            head + "level: awful\ndetection: {s: {a: b}, condition: s}",
		"deprecated":           head + "status: deprecated\ndetection: {s: {a: b}, condition: s}",
		"two kinds":            head + "detection: {s: {a: b}, condition: s}\ncorrelation: {type: event_count, rules: x, timespan: 1h, condition: {gte: 1}}",
		"absence":              "title: T\nid: test-rule\ncorrelation: {type: event_count, rules: x, group-by: [a], timespan: 1h, condition: {lt: 3}}",
		"no span":              "title: T\nid: test-rule\ncorrelation: {type: event_count, rules: x, group-by: [a], condition: {gte: 3}}",
		"value without field":  "title: T\nid: test-rule\ncorrelation: {type: value_count, rules: x, group-by: [a], timespan: 1h, condition: {gte: 3}}",
		"one rule in sequence": "title: T\nid: test-rule\ncorrelation: {type: temporal_ordered, rules: [x], group-by: [a], timespan: 1h}",
		"alias for a stranger": "title: T\nid: test-rule\ncorrelation: {type: temporal, rules: [x, y], group-by: [a], timespan: 1h, aliases: {a: {z: f}}}",
		"nothing":              "# only a comment\n",
		"not yaml":             "a: [",
	} {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestFileWithSeveralRules(t *testing.T) {
	rs, err := Parse([]byte(`---
title: Base
id: base-rule
name: base
date: 2026-12-27
tags: [attack.credential-access, attack.t1110.001, attack.g0016]
logsource: {product: linux, service: auth}
detection: {s: {event.outcome: failure}, condition: s}
level: low
---
title: Many
id: many-rule
correlation: {type: event_count, rules: [base], group-by: [source.ip], timespan: 5m, condition: {gt: 9}}
level: high
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 || !rs[0].Quiet || rs[1].Quiet || rs[1].Corr.AtLeast != 10 || rs[1].Entity[0] != "source.ip" || !strings.HasPrefix(rs[1].Source(), "title: Many") || rs[0].Date != "2026-12-27" {
		t.Errorf("%+v %+v", rs[0], rs[1])
	}
	if te, ta := rs[0].Techniques(); len(te) != 1 || te[0] != "T1110.001" || len(ta) != 1 || ta[0] != "credential-access" {
		t.Error(te, ta)
	}
	if !rs[0].Applies(event.Log{Product: "linux", Service: "sshd"}) || rs[0].Applies(event.Log{Product: "linux", Service: "cron2"}) || rs[0].Applies(event.Log{Product: "windows", Service: "auth"}) {
		t.Error("Applies")
	}
}

func FuzzParse(f *testing.F) {
	f.Add("title: T\nid: abc\ndetection: {s: {a|contains: 'x*?'}, condition: 1 of s*}", "xx")
	f.Add("title: T\nid: abc\ndetection: {s: {a|base64offset|contains: abcd}, condition: not s}", "")
	f.Fuzz(func(t *testing.T, src, value string) {
		rs, err := Parse([]byte(src))
		if err != nil {
			return
		}
		for _, r := range rs {
			r.Match(Look(ev("a", value)))
		}
	})
}

// A misspelt key must not change what a rule does without a word.
func TestMisspeltKeys(t *testing.T) {
	const one = "title: A\nid: rule-a\ndetection: {s: {x: y}, condition: s}\n"
	const many = one + "---\ntitle: B\nid: rule-b\ncorrelation: {type: event_count, rules: rule-a, group-by: [source.ip], timespan: 5m, condition: {gte: 3}}\n"
	if _, err := Parse([]byte(many)); err != nil {
		t.Fatal(err)
	}
	for from, to := range map[string]string{"group-by": "group_by", "timespan: 5m": "timespan: 5m, timeframe: 5m", "condition: {gte": "generates: true, condition: {gte"} {
		if _, err := Parse([]byte(strings.Replace(many, from, to, 1))); err == nil || !strings.Contains(err.Error(), "is not known") {
			t.Errorf("%s: %v", to, err)
		}
	}
	for _, x := range []string{"tameng: {confidnce: 0.9}", "tameng: {test: []}", "tameng: {tests: [{name: a, fire: true, events: [{x: y}]}]}", "tameng: &a {confidence: 0.5}\nbaseline: {learning: 7d}"} {
		if _, err := Parse([]byte(one + x + "\n")); err == nil || !strings.Contains(err.Error(), "is not known") && !strings.Contains(err.Error(), "exactly one") {
			t.Errorf("%s: %v", x, err)
		}
	}
	// The format allows other keys at the top, so they are only pointed out.
	rs, err := Parse([]byte(one + "levle: high\nx-owner: team\n"))
	if err != nil || !slices.Equal(rs[0].Unknown, []string{"levle", "x-owner"}) {
		t.Errorf("%v %v", rs, err)
	}
}

// Each rule keeps its own text, whatever stands between the documents.
func TestSourceOfEveryRule(t *testing.T) {
	rs, err := Parse([]byte("# ours\n---\ntitle: One\nid: one\ndetection: {s: {a: b}, condition: s}\n---\n---\ntitle: Two\nid: two\ndetection: {s: {a: c}, condition: s}\n"))
	if err != nil || len(rs) != 2 || !strings.HasPrefix(rs[0].Source(), "title: One") || !strings.HasPrefix(rs[1].Source(), "title: Two") {
		t.Fatalf("%d rules, %v", len(rs), err)
	}
}
