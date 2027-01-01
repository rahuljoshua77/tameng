package inspect

import (
	"bytes"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// A jsonReader takes JSON apart and hands on each value as it goes, without a
// tree in memory. It reads as leniently as any known parser: comments, single
// quotes, names without quotes, a comma too many, several documents in a row.
// Where a name occurs twice both values are inspected, because parsers disagree
// on which one counts.
type jsonReader struct {
	q     *Request
	b     []byte
	at    int
	path  []string // names of everything that is open
	loose bool     // a careful parser would have stopped
}

// maxLevels are read one by one. What lies deeper is inspected as text.
const maxLevels = 32

// maxName is what is kept of a long name where it would be copied again and again.
const maxName = 80

func (q *Request) parseJSON(b []byte) (loose bool) {
	r := jsonReader{q: q, b: b}
	for r.more() {
		if before := r.at; r.value() == before { // a bracket too many
			r.at++
			r.loose = true
		}
	}
	return r.loose
}

// more goes to the next character that means something. It is false at the end.
func (r *jsonReader) more() bool {
	for ; r.at < len(r.b); r.at++ {
		switch c := r.b[r.at]; {
		case c == ' ' || c == '\n' || c == '\t' || c == '\r':
		case c == '#' || c == '/' && r.at+1 < len(r.b) && (r.b[r.at+1] == '/' || r.b[r.at+1] == '*'):
			r.loose = true
			end := []byte("\n")
			if c == '/' && r.b[r.at+1] == '*' {
				end = []byte("*/")
			}
			i := bytes.Index(r.b[r.at+1:], end)
			if i < 0 {
				r.at = len(r.b)
				return false
			}
			r.at += i + len(end)
		case c < ' ':
			r.loose = true
		default:
			return true
		}
	}
	return false
}

// end notes that something is not finished.
func (r *jsonReader) end() { r.loose = r.loose || !r.q.Truncated }

// value reads one value and returns where it ends. Nothing is read when there is
// none.
func (r *jsonReader) value() int {
	if !r.more() {
		r.end()
		return r.at
	}
	switch c := r.b[r.at]; c {
	case '{', '[':
		switch {
		case len(r.path) >= maxLevels:
			r.deep()
		case c == '{':
			r.object()
		default:
			r.list()
		}
	case '}', ']', ',', ':':
		r.loose = true
	case '"', '\'', '`':
		s := r.text()
		if n := len(r.path); n > 0 && n <= 2 && r.path[n-1] == "query" && (n == 1 || r.path[0] == "[]") && strings.Contains(s, "{") && len(r.q.GraphQL) < maxQueries {
			r.q.GraphQL = append(r.q.GraphQL, gqlOp{s})
		}
		r.put(s, "string")
	default:
		r.put(r.word())
	}
	return r.at
}

func (r *jsonReader) object() {
	r.at++
	if len(r.path) > 0 {
		r.put("", "object")
	}
	var names nameSet
	first, comma := true, false
	for {
		if !r.more() {
			r.end()
			return
		}
		switch c := r.b[r.at]; c {
		case '}':
			r.at++
			r.loose = r.loose || comma
			return
		case ',':
			r.at++
			r.loose = r.loose || comma || first
			first, comma = false, true
			continue
		case ']', ':':
			r.at++
			r.loose = true
			continue
		case '{', '[': // a value where a name should be
			r.loose = true
			r.path = append(r.path, "")
			r.value()
			r.path = r.path[:len(r.path)-1]
			first, comma = false, false
			continue
		}
		r.loose = r.loose || !first && !comma
		first, comma = false, false
		name := ""
		if c := r.b[r.at]; c == '"' || c == '\'' || c == '`' {
			name = r.text()
		} else {
			name, _ = r.word()
			r.loose = true
		}
		if !r.more() || r.b[r.at] != ':' {
			r.loose = true
			r.put(name, "string")
			continue
		}
		r.at++
		if names.twice(name) {
			r.q.odd("body.json-key", .4, "a JSON key occurs twice: "+name)
		}
		r.path = append(r.path, name)
		// name keeps only the beginning of such a name. Whoever chose it could
		// hide the rest, so it is read as a value as well.
		if len(name) > maxName && r.size() > maxPath {
			r.q.add(Field{In: "body", Name: "(key)", Raw: name, Kind: "string"})
		}
		r.value()
		r.path = r.path[:len(r.path)-1]
	}
}

func (r *jsonReader) list() {
	r.at++
	if len(r.path) > 0 {
		r.put("", "array")
	}
	r.path = append(r.path, "[]")
	defer func() { r.path = r.path[:len(r.path)-1] }()
	first, comma := true, false
	for {
		if !r.more() {
			r.end()
			return
		}
		switch r.b[r.at] {
		case ']':
			r.at++
			r.loose = r.loose || comma
			return
		case ',':
			r.at++
			r.loose = r.loose || comma || first
			first, comma = false, true
		case '}', ':':
			r.at++
			r.loose = true
		default:
			r.loose = r.loose || !first && !comma
			first, comma = false, false
			r.value()
		}
	}
}

// text reads a string. Without escapes nothing is copied twice.
func (r *jsonReader) text() string {
	quote := r.b[r.at]
	r.loose = r.loose || quote != '"'
	r.at++
	b := r.b[r.at:]
	end := bytes.IndexByte(b, quote)
	if end < 0 {
		r.at = len(r.b)
		r.end()
		return unescape(string(b))
	}
	if bytes.IndexByte(b[:end], '\\') < 0 {
		r.at += end + 1
		return string(b[:end])
	}
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case quote:
			r.at += i + 1
			return unescape(string(b[:i]))
		}
	}
	r.at = len(r.b)
	r.end()
	return unescape(string(b))
}

var endsWord = charSet(" \t\r\n,:{}[]\"'`#")

// word reads a number, true, false, null or whatever stands without quotes.
func (r *jsonReader) word() (s, kind string) {
	start := r.at
	for r.at < len(r.b) && !endsWord[r.b[r.at]] {
		r.at++
	}
	r.at = max(r.at, start+1)
	switch s = string(r.b[start:r.at]); s {
	case "null":
		return "", "null"
	case "true", "false":
		return s, "bool"
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && c != '-' && c != '.' && c != 'e' && c != 'E' && c != '+' {
			r.loose = true
			return s, "string"
		}
	}
	return s, "number"
}

// deep takes everything up to the end of a value that lies too deep.
func (r *jsonReader) deep() {
	start, open, inside := r.at, 0, false
scan:
	for ; r.at < len(r.b); r.at++ {
		switch c := r.b[r.at]; {
		case c == '\\':
			r.at++
		case c == '"':
			inside = !inside
		case inside:
		case c == '{' || c == '[':
			open++
		case c == '}' || c == ']':
			if open--; open == 0 {
				r.at++
				break scan
			}
		}
	}
	r.at = min(r.at, len(r.b))
	text := string(r.b[start:r.at])
	r.q.add(Field{In: "body", Name: "(deep)", Raw: text})
	quoted(text, func(s, kind string) {
		if kind != "" {
			r.q.extra(Field{In: "body", Name: s, Kind: kind}, func() string { return "(deep)" })
		}
	})
}

// quoted finds everything that stands between two quotes, or outside of them.
// It needs no beginning and no end, so it also reads a piece from the middle of a
// document. For a name kind says what its value is, for all others it is empty.
func quoted(s string, found func(s, kind string)) {
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] != '"' {
			continue
		}
		kind := ""
		if rest := strings.TrimLeft(s[i+1:min(len(s), i+64)], " \t\r\n"); strings.HasPrefix(rest, ":") {
			switch rest = strings.TrimLeft(rest[1:], " \t\r\n"); {
			case strings.HasPrefix(rest, "{"):
				kind = "object"
			case strings.HasPrefix(rest, "["):
				kind = "array"
				if strings.HasPrefix(strings.TrimLeft(rest[1:], " \t\r\n"), `"`) {
					kind = "string"
				}
			default:
				kind = "string"
			}
		}
		name := unescape(s[start:i])
		if kind == "array" {
			name += ".[]"
		}
		found(name, kind)
		start = i + 1
	}
	found(unescape(s[min(start, len(s)):]), "")
}

// unescape reads what a backslash introduces in a JSON string.
func unescape(s string) string {
	i := strings.IndexByte(s, '\\')
	if i < 0 {
		return s
	}
	b := make([]byte, 0, len(s))
	for start := 0; ; {
		b = append(b, s[start:start+i]...)
		at := start + i + 1
		if at >= len(s) {
			return string(b)
		}
		start = at + 1
		switch c := s[at]; c {
		case 'n':
			b = append(b, '\n')
		case 'r':
			b = append(b, '\r')
		case 't':
			b = append(b, '\t')
		case 'b', 'f':
			b = append(b, ' ')
		case 'u':
			v, ok := hex4(s[start:])
			if !ok {
				b = append(b, '\\', 'u')
				break
			}
			start += 4
			if utf16.IsSurrogate(v) && strings.HasPrefix(s[start:], `\u`) {
				if low, ok := hex4(s[start+2:]); ok {
					if full := utf16.DecodeRune(v, low); full != utf8.RuneError {
						v = full
						start += 6
					}
				}
			}
			b = utf8.AppendRune(b, v)
		case 'x':
			if len(s) >= start+2 && unhex(s[start]) >= 0 && unhex(s[start+1]) >= 0 {
				b = append(b, byte(unhex(s[start])<<4|unhex(s[start+1])))
				start += 2
				break
			}
			b = append(b, '\\', 'x')
		default: // a quote, a slash or a backslash
			b = append(b, c)
		}
		if i = strings.IndexByte(s[start:], '\\'); i < 0 {
			return string(append(b, s[start:]...))
		}
	}
}

func hex4(s string) (r rune, ok bool) {
	if len(s) < 4 {
		return 0, false
	}
	for i := range 4 {
		d := unhex(s[i])
		if d < 0 {
			return 0, false
		}
		r = r<<4 | rune(d)
	}
	return r, true
}

// put hands on a value under the names that lead to it.
func (r *jsonReader) put(raw, kind string) {
	f := Field{In: "body", Raw: raw, Kind: kind}
	if !r.q.full(f.In) {
		f.Name = r.name()
		r.q.add(f)
		return
	}
	// Few of so many values need their full name.
	if n := len(r.path); n > 0 {
		if f.Name = r.path[n-1]; f.Name == "[]" && n > 1 {
			// A copy for every element: {"<megabytes>": [1,1,1,...]} must stay cheap.
			f.Name = r.path[n-2][:min(len(r.path[n-2]), maxName)] + ".[]"
		}
	}
	r.q.extra(f, r.name)
}

// maxPath is how long a full name may be before each part of it is cut.
const maxPath = 400

func (r *jsonReader) size() (n int) {
	for _, s := range r.path {
		n += len(s) + 1
	}
	return n
}

func (r *jsonReader) name() string {
	if r.size() > maxPath { // it is stored with every value below it
		short := make([]string, len(r.path))
		for i, s := range r.path {
			short[i] = s[:min(len(s), maxName)]
		}
		return strings.Join(short, ".")
	}
	if len(r.path) == 1 {
		return r.path[0]
	}
	return strings.Join(r.path, ".")
}

// A nameSet remembers the names in one object.
type nameSet struct {
	few  [8]string
	n    int
	many map[string]struct{}
}

func (s *nameSet) twice(name string) bool {
	if s.many != nil {
		_, yes := s.many[name]
		s.many[name] = struct{}{}
		return yes
	}
	for _, x := range s.few[:s.n] {
		if x == name {
			return true
		}
	}
	if s.n < len(s.few) {
		s.few[s.n] = name
		s.n++
		return false
	}
	s.many = make(map[string]struct{}, 32)
	for _, x := range s.few {
		s.many[x] = struct{}{}
	}
	s.many[name] = struct{}{}
	return false
}
