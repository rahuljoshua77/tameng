package sigma

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

// View is an event together with what rules have already worked out about it.
// It must not be used by two goroutines at once.
type View struct {
	E     *event.Event
	lower []lowered // few enough to look through
	all   string
}

type lowered struct{ field, value string }

// Look prepares an event for matching.
func Look(e *event.Event) *View { return &View{E: e} }

func (v *View) low(field string) string {
	for i := range v.lower {
		if v.lower[i].field == field {
			return v.lower[i].value
		}
	}
	s := strings.ToLower(v.E.Get(field))
	if v.lower == nil {
		v.lower = make([]lowered, 0, 8)
	}
	v.lower = append(v.lower, lowered{field, s})
	return s
}

// everything is the text that a search without a field looks at.
func (v *View) everything() string {
	if v.all == "" {
		var b strings.Builder
		b.WriteString(v.E.Message)
		names := make([]string, 0, len(v.E.Fields))
		for k := range v.E.Fields {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			b.WriteByte('\n')
			b.WriteString(v.E.Fields[k])
		}
		v.all = strings.ToLower(b.String())
	}
	return v.all
}

type matcher func(*View) bool

// Match reports whether a single-event rule fits.
func (r *Rule) Match(v *View) bool { return r.match != nil && r.match(v) }

// Applies reports whether the rule is meant for events of this origin.
func (r *Rule) Applies(l event.Log) bool {
	if r.Log.Category != "" && r.Log.Category != l.Category {
		return false
	}
	if r.Log.Product != "" && r.Log.Product != l.Product {
		return false
	}
	if s := r.Log.Service; s != "" && s != l.Service {
		// The authentication log of Linux holds what several services write.
		wide := l.Product == "linux" && (s == "syslog" || s == "auth" && (l.Service == "sshd" || l.Service == "sudo" || l.Service == "cron"))
		if !wide {
			return false
		}
	}
	return true
}

// aliases translate the field names of the Sigma taxonomy. The first name that
// an event has is used, so original names win.
var aliases = map[string][]string{
	"Image":                   {"Image", "process.executable"},
	"CommandLine":             {"CommandLine", "process.command_line"},
	"ParentImage":             {"ParentImage", "process.parent.executable"},
	"ParentCommandLine":       {"ParentCommandLine", "process.parent.command_line"},
	"CurrentDirectory":        {"CurrentDirectory", "process.working_directory"},
	"User":                    {"User", "user.name"},
	"ProcessId":               {"ProcessId", "process.pid"},
	"TargetFilename":          {"TargetFilename", "file.path"},
	"SourceIp":                {"SourceIp", "source.ip"},
	"SourcePort":              {"SourcePort", "source.port"},
	"DestinationIp":           {"DestinationIp", "destination.ip"},
	"DestinationPort":         {"DestinationPort", "destination.port"},
	"DestinationHostname":     {"DestinationHostname", "destination.domain"},
	"Protocol":                {"Protocol", "network.transport"},
	"QueryName":               {"QueryName", "dns.question.name"},
	"query":                   {"query", "dns.question.name"},
	"record_type":             {"record_type", "dns.question.type"},
	"ComputerName":            {"ComputerName", "Computer", "host.name"},
	"src_ip":                  {"src_ip", "source.ip"},
	"dst_ip":                  {"dst_ip", "destination.ip"},
	"src_port":                {"src_port", "source.port"},
	"dst_port":                {"dst_port", "destination.port"},
	"c-ip":                    {"c-ip", "source.ip"},
	"cs-method":               {"cs-method", "http.request.method"},
	"cs-uri":                  {"cs-uri", "url.original"},
	"cs-uri-stem":             {"cs-uri-stem", "url.path"},
	"cs-uri-query":            {"cs-uri-query", "url.query"},
	"c-uri":                   {"c-uri", "url.original"},
	"c-uri-query":             {"c-uri-query", "url.query"},
	"c-useragent":             {"c-useragent", "user_agent.original"},
	"cs-user-agent":           {"cs-user-agent", "user_agent.original"},
	"cs-referer":              {"cs-referer", "http.request.referrer"},
	"cs-host":                 {"cs-host", "url.domain"},
	"cs-username":             {"cs-username", "user.name"},
	"sc-status":               {"sc-status", "http.response.status_code"},
	"verb":                    {"verb", "kubernetes.verb"},
	"objectRef.resource":      {"objectRef.resource", "kubernetes.resource"},
	"objectRef.subresource":   {"objectRef.subresource", "kubernetes.subresource"},
	"objectRef.namespace":     {"objectRef.namespace", "kubernetes.namespace"},
	"type":                    {"type", "auditd.type"},
	"exe":                     {"exe", "auditd.exe"},
	"comm":                    {"comm", "auditd.comm"},
	"syscall":                 {"syscall", "auditd.syscall"},
	"key":                     {"key", "auditd.key"},
	"name":                    {"name", "auditd.name", "file.path"},
	"a0":                      {"a0", "auditd.a0"},
	"a1":                      {"a1", "auditd.a1"},
	"a2":                      {"a2", "auditd.a2"},
	"a3":                      {"a3", "auditd.a3"},
	"responseElements":        {"responseElements"},
	"userIdentity.type":       {"userIdentity.type", "user.type"},
	"additionalEventData.MFA": {"aws.mfa"},
}

// Resolve returns the event field that holds what a rule calls name.
func Resolve(e *event.Event, name string) string {
	for _, f := range aliases[name] {
		if e.Has(f) {
			return f
		}
	}
	return name
}

// --- condition

func compileDetection(d map[string]any, need func(string)) (matcher, error) {
	cond, ok := d["condition"]
	if !ok {
		return nil, errors.New("detection.condition is needed")
	}
	parts := map[string]matcher{}
	for name, body := range d {
		if name == "condition" || name == "timeframe" {
			continue
		}
		m, err := selection(body, need)
		if err != nil {
			return nil, fmt.Errorf("detection.%s: %w", name, err)
		}
		parts[name] = m
	}
	if len(parts) == 0 {
		return nil, errors.New("detection needs at least one selection")
	}
	conds := list(cond)
	if len(conds) == 0 {
		return nil, errors.New("detection.condition must be a text")
	}
	var alternatives []matcher
	for _, c := range conds {
		m, err := condition(c, parts)
		if err != nil {
			return nil, fmt.Errorf("detection.condition: %w", err)
		}
		alternatives = append(alternatives, m)
	}
	return either(alternatives), nil
}

func either(ms []matcher) matcher {
	if len(ms) == 1 {
		return ms[0]
	}
	return func(v *View) bool {
		for _, m := range ms {
			if m(v) {
				return true
			}
		}
		return false
	}
}

func each(ms []matcher) matcher {
	if len(ms) == 1 {
		return ms[0]
	}
	return func(v *View) bool {
		for _, m := range ms {
			if !m(v) {
				return false
			}
		}
		return true
	}
}

var reToken = regexp.MustCompile(`\(|\)|[^\s()]+`)

type parser struct {
	tokens []string
	at     int
	parts  map[string]matcher
	depth  int
}

func condition(s string, parts map[string]matcher) (matcher, error) {
	if strings.Contains(s, "|") {
		return nil, errors.New("aggregations after | are obsolete, write a correlation")
	}
	p := &parser{tokens: reToken.FindAllString(s, -1), parts: parts}
	m, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.at < len(p.tokens) {
		return nil, fmt.Errorf("%q was not expected", p.tokens[p.at])
	}
	return m, nil
}

func (p *parser) peek() string {
	if p.at < len(p.tokens) {
		return p.tokens[p.at]
	}
	return ""
}

func (p *parser) or() (matcher, error) {
	m, err := p.and()
	ms := []matcher{m}
	for err == nil && strings.EqualFold(p.peek(), "or") {
		p.at++
		m, err = p.and()
		ms = append(ms, m)
	}
	if err != nil {
		return nil, err
	}
	return either(ms), nil
}

func (p *parser) and() (matcher, error) {
	m, err := p.not()
	ms := []matcher{m}
	for err == nil && strings.EqualFold(p.peek(), "and") {
		p.at++
		m, err = p.not()
		ms = append(ms, m)
	}
	if err != nil {
		return nil, err
	}
	return each(ms), nil
}

func (p *parser) not() (matcher, error) {
	if p.depth++; p.depth > 50 {
		return nil, errors.New("the condition is nested too deeply")
	}
	defer func() { p.depth-- }()
	t := p.peek()
	p.at++
	switch strings.ToLower(t) {
	case "":
		return nil, errors.New("the condition ends too early")
	case "not":
		m, err := p.not()
		if err != nil {
			return nil, err
		}
		return func(v *View) bool { return !m(v) }, nil
	case "(":
		m, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, errors.New("a closing bracket is missing")
		}
		p.at++
		return m, nil
	case "1", "any", "all":
		if !strings.EqualFold(p.peek(), "of") {
			break
		}
		p.at++
		pattern := p.peek()
		p.at++
		var ms []matcher
		names := make([]string, 0, len(p.parts))
		for n := range p.parts {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			hit := pattern == "them" && !strings.HasPrefix(n, "_")
			if !hit && pattern != "them" {
				hit, _ = path.Match(pattern, n)
			}
			if hit {
				ms = append(ms, p.parts[n])
			}
		}
		if len(ms) == 0 {
			return nil, fmt.Errorf("no selection fits %q", pattern)
		}
		if strings.EqualFold(t, "all") {
			return each(ms), nil
		}
		return either(ms), nil
	}
	m, ok := p.parts[t]
	if !ok {
		return nil, fmt.Errorf("there is no selection called %q", t)
	}
	return m, nil
}

// --- selections

func selection(body any, need func(string)) (matcher, error) {
	switch b := body.(type) {
	case map[string]any:
		if len(b) == 0 {
			return nil, errors.New("the selection is empty")
		}
		names := make([]string, 0, len(b))
		for k := range b {
			names = append(names, k)
		}
		sort.Strings(names)
		var ms []matcher
		for _, k := range names {
			m, err := item(k, b[k], need)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
			ms = append(ms, m)
		}
		return each(ms), nil
	case []any:
		var ms []matcher
		for _, x := range b {
			if m, ok := x.(map[string]any); ok {
				s, err := selection(m, need)
				if err != nil {
					return nil, err
				}
				ms = append(ms, s)
				continue
			}
			ms = append(ms, keyword(scalar(x)))
		}
		if len(ms) == 0 {
			return nil, errors.New("the selection is empty")
		}
		return either(ms), nil
	case string:
		return keyword(b), nil
	}
	return nil, errors.New("a selection must be a map or a list")
}

func scalar(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// keyword looks for a text anywhere in the event.
func keyword(s string) matcher {
	t := text(wild(s), true, true, false)
	return func(v *View) bool { return t(v.everything()) }
}

func item(key string, value any, need func(string)) (matcher, error) {
	name, mods, _ := strings.Cut(key, "|")
	var flags []string
	if mods != "" {
		flags = strings.Split(mods, "|")
	}
	values, isList := value.([]any)
	if !isList {
		values = []any{value}
	}
	if len(values) == 0 {
		return nil, errors.New("the list of values is empty")
	}
	if name == "" { // keywords with modifiers: "|all": [...]
		var ms []matcher
		for _, x := range values {
			ms = append(ms, keyword(scalar(x)))
		}
		for _, f := range flags {
			if f == "all" {
				return each(ms), nil
			}
		}
		return either(ms), nil
	}
	candidates := aliases[name]
	if candidates == nil {
		candidates = []string{name}
	}
	need(candidates[len(candidates)-1])
	field := func(v *View) string {
		for _, c := range candidates[:len(candidates)-1] {
			if v.E.Has(c) {
				return c
			}
		}
		return candidates[len(candidates)-1]
	}

	var all, cased, neq, before, after, inner bool
	var kind, clock string
	var reflags string
	var encode []string
	for i, f := range flags {
		switch f {
		case "all":
			all = true
		case "cased":
			cased = true
		case "neq":
			neq = true
		case "contains":
			inner = true
		case "startswith":
			before = true
		case "endswith":
			after = true
		case "re", "cidr", "lt", "lte", "gt", "gte", "exists", "fieldref":
			if kind != "" {
				return nil, fmt.Errorf("the modifiers %s and %s cannot be combined", kind, f)
			}
			kind = f
		case "i", "m", "s":
			if i == 0 || kind != "re" {
				return nil, fmt.Errorf("the modifier %s belongs after re", f)
			}
			reflags += f
		case "minute", "hour", "day", "week", "month", "year":
			clock = f
		case "base64", "base64offset", "wide", "utf16le", "utf16be", "utf16", "windash":
			encode = append(encode, f)
		case "expand":
			return nil, errors.New("placeholders (expand) are not supported, write the values out")
		default:
			return nil, fmt.Errorf("the modifier %s is not known", f)
		}
	}

	var ms []matcher
	for _, x := range values {
		m, err := one(field, x, kind, clock, reflags, encode, cased, before, after, inner)
		if err != nil {
			return nil, err
		}
		ms = append(ms, m)
	}
	m := either(ms)
	if all {
		if !isList || len(values) < 2 {
			return nil, errors.New("the modifier all needs a list of values")
		}
		m = each(ms)
	}
	if neq {
		inner := m
		m = func(v *View) bool { return !inner(v) }
	}
	return m, nil
}

func one(field func(*View) string, x any, kind, clock, reflags string, encode []string, cased, before, after, inner bool) (matcher, error) {
	if clock != "" {
		n, ok := number(x)
		if !ok {
			return nil, fmt.Errorf("%s needs a number", clock)
		}
		return func(v *View) bool { return compare(float64(clockPart(v.E, clock)), kind, n) }, nil
	}
	switch kind {
	case "exists":
		want, ok := x.(bool)
		if !ok {
			return nil, errors.New("exists needs true or false")
		}
		return func(v *View) bool { return v.E.Has(field(v)) == want }, nil
	case "lt", "lte", "gt", "gte":
		n, ok := number(x)
		if !ok {
			return nil, fmt.Errorf("%s needs a number", kind)
		}
		return func(v *View) bool {
			f, err := strconv.ParseFloat(v.E.Get(field(v)), 64)
			return err == nil && compare(f, kind, n)
		}, nil
	case "cidr":
		p, err := netip.ParsePrefix(scalar(x))
		if err != nil {
			return nil, fmt.Errorf("%v is not a network", x)
		}
		p = p.Masked()
		return func(v *View) bool {
			ip, err := netip.ParseAddr(v.E.Get(field(v)))
			return err == nil && p.Contains(ip.Unmap())
		}, nil
	case "fieldref":
		other := scalar(x)
		return func(v *View) bool {
			a, b := v.low(field(v)), v.low(Resolve(v.E, other))
			switch {
			case b == "":
				return false
			case inner:
				return strings.Contains(a, b)
			case before:
				return strings.HasPrefix(a, b)
			case after:
				return strings.HasSuffix(a, b)
			}
			return a == b
		}, nil
	case "re":
		src := scalar(x)
		if reflags != "" {
			src = "(?" + reflags + ")" + src
		}
		re, err := regexp.Compile(src)
		if err != nil {
			return nil, fmt.Errorf("the expression is not valid in RE2, which has no lookarounds or backreferences: %w", err)
		}
		return func(v *View) bool { return re.MatchString(v.E.Get(field(v))) }, nil
	}
	if x == nil {
		return func(v *View) bool { return v.E.Get(field(v)) == "" }, nil
	}
	patterns := []pattern{wild(scalar(x))}
	for _, enc := range encode {
		var next []pattern
		for _, p := range patterns {
			more, err := transform(p, enc)
			if err != nil {
				return nil, err
			}
			next = append(next, more...)
		}
		patterns = next
		if enc == "base64" || enc == "base64offset" {
			cased = true
		}
	}
	var tests []func(string) bool
	for _, p := range patterns {
		tests = append(tests, text(p, inner || before, inner || after, cased))
	}
	return func(v *View) bool {
		f := field(v)
		s := ""
		if cased {
			s = v.E.Get(f)
		} else {
			s = v.low(f)
		}
		for _, t := range tests {
			if t(s) {
				return true
			}
		}
		return false
	}, nil
}

func compare(a float64, op string, b float64) bool {
	switch op {
	case "lt":
		return a < b
	case "lte":
		return a <= b
	case "gt":
		return a > b
	case "gte":
		return a >= b
	}
	return a == b
}

func clockPart(e *event.Event, part string) int {
	t := e.Time
	switch part {
	case "minute":
		return t.Minute()
	case "hour":
		return t.Hour()
	case "day":
		return t.Day()
	case "week":
		_, w := t.ISOWeek()
		return w
	case "month":
		return int(t.Month())
	}
	return t.Year()
}

// --- texts with wildcards

// pattern is a list of literal pieces with wildcards between them.
type pattern []piece

type piece struct {
	text string
	wild byte // 0, '*' or '?'
}

// wild reads * and ? with the escapes of Sigma: \* \? and \\ before a wildcard.
func wild(s string) pattern {
	var p pattern
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			p = append(p, piece{text: b.String()})
			b.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s) && (s[i+1] == '*' || s[i+1] == '?'):
			b.WriteByte(s[i+1])
			i++
		case c == '\\' && i+2 < len(s) && s[i+1] == '\\' && (s[i+2] == '*' || s[i+2] == '?'):
			b.WriteByte('\\')
			i++
		case c == '*' || c == '?':
			flush()
			if c == '*' && len(p) > 0 && p[len(p)-1].wild == '*' {
				continue
			}
			p = append(p, piece{wild: c})
		default:
			b.WriteByte(c)
		}
	}
	flush()
	return p
}

// text compiles a pattern into the cheapest test. open and shut say that
// anything may follow or come before.
func text(p pattern, open, shut, cased bool) func(string) bool {
	star := piece{wild: '*'}
	if shut && (len(p) == 0 || p[0].wild != '*') {
		p = append(pattern{star}, p...)
	}
	if open && (len(p) == 0 || p[len(p)-1].wild != '*') {
		p = append(append(pattern{}, p...), star)
	}
	if !cased {
		q := make(pattern, len(p))
		for i, x := range p {
			q[i] = piece{strings.ToLower(x.text), x.wild}
		}
		p = q
	}
	lit := func(i int) (string, bool) { return p[i].text, p[i].wild == 0 }
	switch len(p) {
	case 0:
		return func(s string) bool { return s == "" }
	case 1:
		if t, ok := lit(0); ok {
			return func(s string) bool { return s == t }
		}
		if p[0].wild == '*' {
			return func(s string) bool { return true }
		}
	case 2:
		if t, ok := lit(0); ok && p[1].wild == '*' {
			return func(s string) bool { return strings.HasPrefix(s, t) }
		}
		if t, ok := lit(1); ok && p[0].wild == '*' {
			return func(s string) bool { return strings.HasSuffix(s, t) }
		}
	case 3:
		if t, ok := lit(1); ok && p[0].wild == '*' && p[2].wild == '*' {
			return func(s string) bool { return strings.Contains(s, t) }
		}
	}
	var b strings.Builder
	b.WriteString(`(?s)^`)
	for _, x := range p {
		switch x.wild {
		case '*':
			b.WriteString(`.*`)
		case '?':
			b.WriteByte('.')
		default:
			b.WriteString(regexp.QuoteMeta(x.text))
		}
	}
	b.WriteByte('$')
	re, err := regexp.Compile(b.String())
	if err != nil { // cannot happen: every literal is quoted
		return func(string) bool { return false }
	}
	return re.MatchString
}

func transform(p pattern, how string) ([]pattern, error) {
	if how == "windash" {
		out := []pattern{p}
		for _, dash := range []string{"/", "–", "—", "―", "-"} {
			q := make(pattern, len(p))
			changed := false
			for i, x := range p {
				t := x.text
				for _, from := range []string{" -", " /"} {
					t = strings.ReplaceAll(t, from, " "+dash)
				}
				if i == 0 && x.wild == 0 && (strings.HasPrefix(t, "-") || strings.HasPrefix(t, "/")) {
					t = dash + t[1:]
				}
				changed = changed || t != x.text
				q[i] = piece{t, x.wild}
			}
			if changed {
				out = append(out, q)
			}
		}
		return out, nil
	}
	s := ""
	for _, x := range p {
		if x.wild != 0 {
			return nil, fmt.Errorf("%s cannot be used with wildcards", how)
		}
		s += x.text
	}
	switch how {
	case "wide", "utf16le", "utf16be", "utf16":
		var b strings.Builder
		if how == "utf16" {
			b.WriteString("\xFF\xFE")
		}
		for _, u := range utf16.Encode([]rune(s)) {
			if how == "utf16be" {
				b.WriteByte(byte(u >> 8))
				b.WriteByte(byte(u))
			} else {
				b.WriteByte(byte(u))
				b.WriteByte(byte(u >> 8))
			}
		}
		return []pattern{{piece{text: b.String()}}}, nil
	case "base64":
		return []pattern{{piece{text: strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(s)), "=")}}}, nil
	case "base64offset":
		// The text can begin at any of three positions. Only the characters that
		// do not depend on their neighbours can be looked for.
		var out []pattern
		for off := range 3 {
			enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(" ", off) + s))
			from := [...]int{0, 2, 3}[off]
			to := len(enc)
			switch (len(s) + off) % 3 {
			case 1:
				to -= 3
			case 2:
				to -= 2
			}
			if to <= from {
				return nil, errors.New("the text is too short for base64offset")
			}
			out = append(out, pattern{piece{text: enc[from:to]}})
		}
		return out, nil
	}
	return nil, fmt.Errorf("the modifier %s is not known", how)
}
