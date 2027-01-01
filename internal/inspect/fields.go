package inspect

import (
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// maxFields limits the list of each part of a request: address, headers, cookies
// and body. What comes after is inspected as well and then forgotten.
const maxFields = 1024

// Field is one attacker-controllable value and where it came from.
type Field struct {
	In    string // path | query | header | cookie | body | file
	Name  string // parameter name, dotted for JSON
	Raw   string
	Kind  string // JSON type for body fields: string number bool null object array
	Norm  Normalized
	Free  bool // natural-language text such as a comment
	Noise bool // long scrambled text, in which short patterns occur by chance
}

// Where names the field in signals, patches and the profile.
func (f Field) Where() string {
	if len(f.Name) > 200 {
		return f.In + ":" + strings.ToValidUTF8(f.Name[:200], "") + "..."
	}
	return f.In + ":" + f.Name
}

// Request is the parsed, normalized view the detectors work on.
type Request struct {
	Method    string
	RawPath   string // as received, before any cleaning
	Path      string // canonical: decoded, cleaned, no trailing slash
	Header    http.Header
	Fields    []Field
	GraphQL   []gqlOp
	Truncated bool // body is only the beginning
	Overflow  bool // there are more fields than the list has room for
	Odd       []Oddity
	Upgrade   bool

	opt     Options
	nested  int           // multipart bodies inside one another
	size    int           // of the body
	listed  [4]int        // fields of each part in the list
	found   []core.Signal // in fields that are not in the list
	checked string        // the last name of theirs that was looked at
	work    work
}

// Parse is Read for an application without any settings.
func Parse(r *http.Request, body []byte, truncated bool) *Request {
	return Read(r, body, truncated, Options{})
}

// Read builds a Request. body is the inspected prefix; truncated says there was
// more. Whoever calls it calls Done when the inspection is over.
func Read(r *http.Request, body []byte, truncated bool, opt Options) *Request {
	raw := r.URL.EscapedPath()
	if u := r.RequestURI; strings.HasPrefix(u, "/") {
		raw, _, _ = strings.Cut(u, "?")
	}
	q := &Request{
		Method: r.Method, RawPath: raw, Header: r.Header,
		Fields:    make([]Field, 0, 8+len(r.Header)),
		Truncated: truncated,
		Upgrade:   strings.EqualFold(r.Header.Get("Upgrade"), "websocket"),
		opt:       opt,
		work:      work{left: maxWork},
	}
	complete := false
	defer func() {
		if !complete {
			q.Done() // or a mistake in here would keep a slot for ever
		}
	}()
	q.override(r)
	q.add(Field{In: "path", Name: "", Raw: raw})
	q.Path = cleanPath(q.Fields[0].Norm.Text) // decoded once for both
	for _, s := range strings.Split(raw, "/") {
		if len(s) >= 12 && decodeBase64Text(decodePercent(s)) != "" {
			q.add(Field{In: "path", Name: "", Raw: s})
		}
	}
	param := func(pair string) {
		if k, v, _ := strings.Cut(pair, "="); pair != "" {
			q.add(Field{In: "query", Name: queryDecode(k), Raw: queryDecode(v), Kind: "string"})
		}
	}
	for all, pair := r.URL.RawQuery, ""; all != ""; {
		pair, all, _ = strings.Cut(all, "&")
		param(pair) // to most applications ";" is part of the value
		if _, rest, ok := strings.Cut(pair, ";"); ok {
			for _, p := range strings.Split(rest, ";") {
				param(p) // to some it starts the next parameter
			}
		}
	}
	for name, vals := range r.Header {
		for _, v := range vals {
			if name != "Cookie" && (!skipHeader[name] || strings.ContainsAny(v, "$<>{}'|\\%`")) {
				q.add(Field{In: "header", Name: name, Raw: v})
			}
		}
	}
	// Not r.Cookies: it leaves out what it cannot read, and applications do not.
	for _, line := range r.Header.Values("Cookie") {
		for _, c := range strings.Split(line, ";") {
			if k, v, _ := strings.Cut(strings.TrimSpace(c), "="); k != "" || v != "" {
				q.add(Field{In: "cookie", Name: k, Raw: queryDecode(v)})
			}
		}
	}
	q.parseBody(r.Header, body)
	complete = true
	return q
}

// Done ends the inspection.
func (q *Request) Done() { q.work.rest() }

// Shrink forgets what only the inspection needed. A visitor may take long to
// read the answer, and meanwhile a large body should not be in memory twice.
func (q *Request) Shrink() {
	if q.size < 32<<10 {
		return
	}
	for i := range q.Fields {
		f := &q.Fields[i]
		if f.Raw != "" {
			f.Raw = "-"
		}
		f.Norm = Normalized{Text: strings.Clone(f.Norm.Text)}
	}
	clear(q.GraphQL) // NewTail still asks whether there was any
	q.GraphQL, q.found = q.GraphQL[:min(len(q.GraphQL), 1)], nil
}

var overrideHeaders = []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override"}

// override follows a header that asks the application to treat the request as
// another method. Everything after this judges the method that will be carried
// out, so the header is no way around a check. A request for a harmless method
// is not believed.
func (q *Request) override(r *http.Request) {
	for _, h := range overrideHeaders {
		switch v := strings.ToUpper(strings.TrimSpace(r.Header.Get(h))); v {
		case "PUT", "PATCH", "DELETE", "POST":
			q.Method = v
		}
	}
}

// Accept-style headers carry long, regular, harmless lists, so they are looked
// at only when they contain what no such list does. Cookie is parsed on its own.
var skipHeader = map[string]bool{
	"Accept": true, "Accept-Encoding": true, "Accept-Language": true, "Cookie": true,
	"Content-Length": true, "Connection": true, "Cache-Control": true, "Pragma": true,
	"Sec-Ch-Ua": true, "Sec-Ch-Ua-Platform": true, "Sec-Ch-Ua-Mobile": true,
	"If-None-Match": true, "If-Modified-Since": true, "Sec-Websocket-Key": true, "Date": true,
}

func part4(in string) int {
	switch in {
	case "header":
		return 1
	case "cookie":
		return 2
	case "body", "file":
		return 3
	}
	return 0
}

func (q *Request) full(in string) bool { return q.listed[part4(in)] >= maxFields }

func (q *Request) add(f Field) {
	if q.full(f.In) {
		q.extra(f, nil)
		return
	}
	q.listed[part4(f.In)]++
	q.Fields = append(q.Fields, q.finished(f))
}

// extra inspects a field for which there is no room in the list, so that
// thousands of harmless ones in front of an attack hide nothing. full returns
// the complete name when it is longer than the one in f.
func (q *Request) extra(f Field, full func() string) {
	q.Overflow = true
	if q.work.left < 0 {
		return
	}
	var sigs []core.Signal
	if f.Name != q.checked { // the elements of a list share a name
		q.checked = f.Name
		if tellingName(f.Name) {
			sigs = keySignals(q, &f)
		}
	}
	// Numbers and the like carry nothing, and neither do two characters.
	if f.Kind != "number" && f.Kind != "bool" && f.Kind != "null" && (len(f.Raw) > 2 || len(f.Name) > 3 && f.Kind != "object" && f.Kind != "array") {
		if !q.work.spend(max(64, len(f.Raw))) {
			return
		}
		f = q.finished(f)
		sigs = append(sigs, payloads(&f, &q.work)...)
		sigs = append(sigs, tokenSignals(&f, q.opt)...)
		sigs = append(sigs, urlSignals(q, &f, q.opt)...)
	}
	for _, s := range sigs {
		if full != nil {
			f.Name = full()
			s.Where = f.Where()
		}
		if len(q.found) < 64 && !slices.ContainsFunc(q.found, func(x core.Signal) bool { return x.Rule == s.Rule && x.Confidence >= s.Confidence }) {
			q.found = append(q.found, s)
		}
	}
}

func (q *Request) finished(f Field) Field {
	f.Norm = Normalize(f.Raw)
	f.Noise = looksLikeNoise(f.Norm.Text)
	f.Free = f.In == "body" && looksLikeProse(f.Norm.Text)
	return f
}

func queryDecode(s string) string {
	return decodePercent(strings.ReplaceAll(s, "+", " "))
}

// CanonicalPath is the path rules, profiles and limits are keyed on, so that
// /API//users/./1/ and /api/users/1 are the same place.
func CanonicalPath(raw string) string { return cleanPath(Normalize(raw).Text) }

// cleanPath does the same with a path that is already decoded.
func cleanPath(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = strings.ReplaceAll(p, `\`, "/")
	segs := strings.Split(p, "/")
	for i, s := range segs { // drop ;matrix=params
		segs[i], _, _ = strings.Cut(s, ";")
	}
	return path.Clean("/" + strings.ToLower(strings.Join(segs, "/")))
}

// looksLikeNoise is true for long scrambled text such as the telemetry of
// anti-bot scripts. Any short pattern occurs in it sooner or later.
func looksLikeNoise(s string) bool { return len(s) >= 200 && scrambled(s[:min(len(s), 4096)]) }

// scrambledAround says the same about the neighbourhood of a match. Telemetry
// often starts with readable parts and turns into noise further on.
func scrambledAround(text, match string) bool {
	if len(text) < 400 {
		return false
	}
	at := max(0, strings.Index(text, match))
	before, after := text[max(0, at-150):at], text[min(len(text), at+len(match)):min(len(text), at+len(match)+150)]
	return len(before)+len(after) >= 200 && scrambled(before+after)
}

func scrambled(s string) bool {
	odd, broken := 0, 0
	for _, r := range s {
		if r == utf8.RuneError || r < 9 {
			broken++
		}
	}
	if broken*10 > len(s) {
		return true // binary data
	}
	for i := 0; i < len(s); i++ {
		if oddSymbols[s[i]] || s[i] >= 0x80 {
			odd++
		}
	}
	return odd*12 > len(s) && !strings.Contains(s, "    ") && strings.Count(s, " ")*14 < len(s)
}

// looksLikeProse is true for natural-language text. Prose may contain the words
// "select" or "drop" by accident, so injection rules discount it.
func looksLikeProse(s string) bool {
	if len(s) < 12 {
		return false
	}
	var (
		words, letters  int // words have two letters or more
		fields, start   int // what stands between blanks
		symbols, length int
		inside, foreign bool
	)
	end := func(at int) {
		if inside {
			fields++
			// A word that long is padding. It must not make the rest look harmless.
			if n := at - start; n <= 60 {
				length += n + 1
			}
			inside = false
		}
	}
	for i, r := range s {
		foreign = foreign || r > 127
		letter, blank := false, false
		if r < 128 {
			letter, blank = r|0x20 >= 'a' && r|0x20 <= 'z', r == ' ' || r >= '\t' && r <= '\r'
		} else {
			letter, blank = unicode.IsLetter(r), unicode.IsSpace(r)
		}
		if letter {
			if letters++; letters == 2 {
				words++
			}
		} else {
			letters = 0
		}
		if blank {
			end(i)
			continue
		}
		if !inside {
			inside, start = true, i
		}
		if r < 128 && proseSymbols[r] {
			symbols++
		}
	}
	end(len(s))
	// Without spaces it is a path, a URL or a payload, unless the language is
	// written that way.
	return words >= 4 && (fields >= 4 || foreign) && symbols*12 < length
}

var (
	proseSymbols = charSet("=<>(){}[];'\"|&$%*\\`")
	oddSymbols   = charSet("!#$%^*|~`\\@?+<>\x00\x01\x02\x03\x04\x05\x06\x07\x08")
)

func charSet(s string) (t [256]bool) {
	for i := 0; i < len(s); i++ {
		t[s[i]] = true
	}
	return t
}

// Host returns the lower-case host of an absolute or scheme-relative URL value.
func urlHost(s string) (scheme, host string, ok bool) {
	s = strings.TrimSpace(strings.ReplaceAll(s, `\`, "/"))
	if strings.HasPrefix(s, "//") {
		s = "http:" + s
	}
	i := strings.Index(s, ":")
	if i <= 0 || i > 12 {
		return "", "", false
	}
	scheme = strings.ToLower(s[:i])
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		return scheme, strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")), true
	}
	rest := strings.TrimLeft(s[i+1:], "/")
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	if j := strings.LastIndex(rest, "@"); j >= 0 {
		rest = rest[j+1:]
	}
	if j := strings.LastIndex(rest, ":"); j >= 0 && !strings.Contains(rest, "]") {
		rest = rest[:j]
	}
	return scheme, strings.ToLower(strings.Trim(rest, "[].")), rest != ""
}
