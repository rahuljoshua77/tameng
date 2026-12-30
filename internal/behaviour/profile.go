// Package behaviour remembers what actors did and what each route normally
// receives. It finds attacks that look harmless one request at a time.
package behaviour

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/inspect"
)

const (
	matureRequests = 60 // a route profile is trusted after this many clean requests...
	matureActors   = 6  // ...from this many different actors, so one client cannot train it
	collapseAt     = 25 // distinct successful children before a path segment becomes {var}
	actorSetCap    = 64
)

type paramStat struct {
	n        int
	actors   map[string]struct{}
	kinds    map[string]int
	maxLen   int
	high     extreme // largest numbers
	low      extreme // smallest positive numbers
	negative set     // who sent a negative number
	choices
}

// sentNegative tells that a visitor sent negative numbers before anybody could
// say that this is unusual.
func (p *paramStat) sentNegative(who string) bool { _, ok := p.negative[who]; return ok }

// An extreme holds the most extreme numbers of three visitors. Only the least of
// them counts as normal, so that one visitor cannot teach what is.
type extreme struct {
	who [3]string
	v   [3]float64
	n   int
}

func (e *extreme) add(who string, v float64, further func(a, b float64) bool) {
	at := e.n
	for i := range e.n {
		if e.who[i] == who {
			if !further(v, e.v[i]) {
				return
			}
			at = i
			break
		}
	}
	switch {
	case at < e.n:
	case e.n < len(e.v):
		e.n++
	case further(v, e.v[e.n-1]):
		at = e.n - 1
	default:
		return
	}
	e.who[at], e.v[at] = who, v
	for ; at > 0 && further(e.v[at], e.v[at-1]); at-- {
		e.who[at], e.who[at-1], e.v[at], e.v[at-1] = e.who[at-1], e.who[at], e.v[at-1], e.v[at]
	}
}

// usual is the limit of what is normal, 0 when nothing is known.
func (e *extreme) usual() float64 {
	if e.n == 0 {
		return 0
	}
	return e.v[e.n-1]
}

func larger(a, b float64) bool  { return a > b }
func smaller(a, b float64) bool { return a < b }

type routeStat struct {
	n       int
	actors  map[string]struct{}
	params  map[string]*paramStat
	shelves map[string]*shelf // by the field that names the record, "" for the path
	known   int               // answers to visitors whose account the application named
	nobody  int               // answers to visitors without a login
	bodies  map[string]int    // clean requests by kind of body: json, xml, form...
}

// A shelf holds what is known about the records that one part of a request
// names, such as the last number of the path or the field order_id.
type shelf struct {
	objects   map[string]*object
	reread    int            // objects read at least twice
	shared    int            // of those, read by more than one session
	anonymous int            // successful reads without a session
	perSess   map[string]int // objects per session
	contested map[string]time.Time
	hoarders  set // accounts that claimed far more objects than others
	back      set // who came back to a record of their own, so they really use this route
}

type object struct {
	owner   string
	account bool // owner is an account, not merely a session
	reads   int
	shared  bool
	since   time.Time // when the owner was first seen with it
	before  string    // the hoarder it was taken from, if any
}

func newRoute() *routeStat {
	return &routeStat{actors: map[string]struct{}{}, params: map[string]*paramStat{}, shelves: map[string]*shelf{}}
}

// shelf returns nil when a route names records in more ways than Tameng follows.
func (r *routeStat) shelf(field string) *shelf {
	s := r.shelves[field]
	if s == nil && len(r.shelves) < 4 {
		s = &shelf{objects: map[string]*object{}, perSess: map[string]int{}, contested: map[string]time.Time{}, hoarders: set{}, back: set{}}
		r.shelves[field] = s
	}
	return s
}

func (r *routeStat) mature() bool { return r.n >= matureRequests && len(r.actors) >= matureActors }

// others counts the visitors who used the route without trouble, except one.
func (r *routeStat) others(actor string) int {
	n := len(r.actors)
	if _, ok := r.actors[actor]; ok {
		n--
	}
	return n
}

// Whether the records of a shelf belong to one person each.
const (
	public    = iota // or nobody can say yet
	contested        // it looked private, but its users open records of each other
	private
)

// kind reports whether the records of a shelf normally belong to one session
// each, as orders do and public products do not.
//
// A record that only one session ever opened proves nothing: a large public
// catalogue looks like that too. The evidence is records that were opened again
// and still only ever by the same session. Any anonymous success means public.
//
// Several owners who open each other's records mean that the guess was wrong.
// They are counted by network, and only when they own records here themselves
// and the application answered, because an attacker must not be able to end the
// protection of everybody. Even then nobody may collect records in bulk.
func (s *shelf) kind(now time.Time) int {
	if s.reread < 20 || len(s.perSess) < matureActors || s.shared*20 > s.reread || s.anonymous > 0 {
		return public
	}
	for k, at := range s.contested {
		if now.Sub(at) > 24*time.Hour {
			delete(s.contested, k)
		}
	}
	if len(s.contested) >= max(5, len(s.perSess)/20) {
		return contested
	}
	return private
}

var (
	reInt  = regexp.MustCompile(`^\+?\d+$`) // a leading + is a phone number
	reUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reHex  = regexp.MustCompile(`^[0-9a-f]{16,}$`)
	reLong = regexp.MustCompile(`^[\w.~-]*\d[\w.~-]*$`)
	// What many applications read as the number in front: 50abc, 50.0, 50%20.
	reLoose = regexp.MustCompile(`^\+?(\d+)[^\d/]`)
)

// number writes a number the way that a database compares it, or 50 and 050
// would be two records.
func number(s string) string {
	if s = strings.TrimLeft(s, "+0"); s == "" {
		return "0"
	}
	return s
}

// A record is something that a request names by its number.
type record struct {
	route, field, id string
	foreign          bool // it belongs to somebody else
	loose            bool // written in a way that no ordinary client uses
}

func (r record) key() string { return r.route + r.field + "#" + r.id }

// reRecordName matches fields that name a record of a person, in English and
// Indonesian. Fields that name a thing, such as product_id, are left out.
var reRecordName = regexp.MustCompile(`(?i)^(?:id|uid|uuid|(?:(?:order|invoice|transaction|trx|payment|account|user|customer|member|profile|address|document|doc|file|ticket|message|chat|thread|conversation|report|claim|policy|donation|donor|campaigner|withdrawal|booking|reservation|subscription|card|wallet|bill|statement|attachment|patient|employee|beneficiary|application|contract|shipment|pesanan|tagihan|transaksi|pembayaran|akun|pengguna|pelanggan|anggota|alamat|dokumen|berkas|tiket|pesan|klaim|polis|donasi|donatur|penarikan|kartu|pengajuan)[_-]?(?:id|uid|uuid|no|nr|number|num|code|ref|kode|nomor)|(?:id|no|nomor|kode)[_-](?:order|invoice|transaksi|trx|pembayaran|akun|user|pengguna|pelanggan|anggota|pesanan|tagihan|tiket|klaim|polis|donasi|pengajuan)|invoice|order|trx))$`)

// maxRecords is how many records of one request are looked at.
const maxRecords = 3

// recordsOf lists what a request opens: the last number in its path, and fields
// that name a record.
func (t *Tracker) recordsOf(q *inspect.Request, route, id string) (out []record) {
	if id != "" {
		out = append(out, record{route: route, id: id})
	} else if alt, n := t.loosely(q); n != "" {
		out = append(out, record{route: alt, id: n, loose: true})
	}
	for i := range q.Fields {
		f := &q.Fields[i]
		if len(out) == maxRecords || f.In != "query" && f.In != "body" || len(f.Name) > 80 || len(f.Raw) == 0 || len(f.Raw) > 80 {
			continue
		}
		name := f.Name[strings.LastIndexByte(f.Name, '.')+1:]
		if f.In == "body" && name == f.Name && q.Method == "POST" && strings.EqualFold(name, "id") || !t.namesRecord(name) {
			continue // the id of something new is chosen by whoever creates it
		}
		v := strings.TrimSpace(f.Norm.Text)
		switch low := strings.ToLower(v); {
		case reInt.MatchString(v):
			v = number(v)
		case reUUID.MatchString(low), reHex.MatchString(low), len(v) >= 6 && len(v) <= 64 && reLong.MatchString(v):
			v = low
		default:
			if m := reLoose.FindStringSubmatch(v); m != nil {
				v = number(m[1])
			} else {
				continue
			}
		}
		out = append(out, record{route: route, field: f.Where(), id: v})
	}
	return out
}

func (t *Tracker) namesRecord(name string) bool {
	yes, known := t.names[name]
	if !known {
		if len(t.names) >= 4096 {
			clear(t.names)
		}
		yes = reRecordName.MatchString(name)
		t.names[name] = yes
	}
	return yes
}

// loosely finds a route with numbers in the place where a path has 50abc.
func (t *Tracker) loosely(q *inspect.Request) (route, id string) {
	segs := segments(q.Path)
	for i := len(segs) - 1; i >= 0; i-- {
		m := reLoose.FindStringSubmatch(segs[i])
		if m == nil {
			continue
		}
		segs[i] = m[1]
		route, id = t.template(q.Method, "/"+strings.Join(segs, "/"))
		if r := t.routes[route]; r != nil && r.shelves[""] != nil {
			return route, id
		}
		return "", ""
	}
	return "", ""
}

// segments splits a path into at most 16 short parts, so that a route name stays
// small whatever a visitor sends.
func segments(path string) []string {
	segs := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 16)
	for i := range segs {
		segs[i] = clip(segs[i])
	}
	return segs
}

// template replaces variable path segments so /orders/71 and /orders/72
// share one profile. id is the last variable segment.
func (t *Tracker) template(method, path string) (route, id string) {
	segs := segments(path)
	prefix := ""
	for i, s := range segs {
		out := s
		switch {
		case reInt.MatchString(s):
			out, id = "{int}", number(s)
		case reUUID.MatchString(s):
			out, id = "{uuid}", s
		case strings.Contains(s, "@"): // route names appear in logs and reach the AI
			out, id = "{email}", s
		case reHex.MatchString(s):
			out, id = "{hex}", s
		case len(s) > 20 && reLong.MatchString(s):
			out, id = "{token}", s
		case core.Redact(s) != s: // such as a telephone number with dashes
			out, id = "{masked}", s
		case len(t.children[prefix]) >= collapseAt && !t.fixed(prefix, s):
			out = "{var}"
		}
		segs[i] = out
		prefix += "/" + out
	}
	return method + " /" + strings.Join(segs, "/"), id
}

// fixed keeps segments that have children of their own, e.g. /api/v1.
func (t *Tracker) fixed(prefix, seg string) bool {
	_, ok := t.children[prefix+"/"+seg]
	return ok
}

// learnPath records a path that exists, so high-cardinality levels collapse.
func (t *Tracker) learnPath(path string) {
	prefix := ""
	for _, s := range segments(path) {
		if reInt.MatchString(s) || reUUID.MatchString(s) || reHex.MatchString(s) || strings.Contains(s, "@") {
			s = "{id}"
		}
		set := t.children[prefix]
		if set == nil {
			if len(t.children) > 20000 {
				return
			}
			set = map[string]struct{}{}
			t.children[prefix] = set
		}
		if len(set) < 4*collapseAt {
			set[s] = struct{}{}
		}
		prefix += "/" + s
	}
}

// kindOf is the coarse type used to notice that a field stopped looking like
// itself.
func kindOf(f *inspect.Field) string {
	switch f.Kind {
	case "object", "array", "bool", "null":
		return f.Kind
	}
	v := strings.TrimSpace(f.Norm.Text)
	switch {
	case v == "":
		return "empty"
	case reInt.MatchString(strings.TrimPrefix(v, "-")):
		return "int"
	case v == "true" || v == "false":
		return "bool"
	case reUUID.MatchString(strings.ToLower(v)):
		return "uuid"
	}
	if _, err := strconv.ParseFloat(v, 64); err == nil {
		return "float"
	}
	if u, err := url.Parse(v); err == nil && u.Scheme != "" && u.Host != "" {
		return "url"
	}
	for _, r := range v {
		if !(r == '-' || r == '_' || r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return "text"
		}
	}
	return "word"
}

// profiled lists the fields worth learning.
func profiled(f *inspect.Field) bool {
	return (f.In == "query" || f.In == "body") && f.Name != "" && f.Name != "(raw)" && len(f.Name) <= 80
}

// dominant returns the kind that covers at least 98% of what was seen.
func (p *paramStat) dominant() string {
	for k, n := range p.kinds {
		if n*100 >= p.n*98 {
			return k
		}
	}
	return ""
}

// learn takes a clean request into the profile. Extremes are counted by network.
func (r *routeStat) learn(actor, network string, fields []inspect.Field) {
	r.n++
	if len(r.actors) < actorSetCap {
		r.actors[actor] = struct{}{}
	}
	for i := range fields {
		f := &fields[i]
		if !profiled(f) {
			continue
		}
		key := f.Where()
		p := r.params[key]
		if p == nil {
			if len(r.params) >= 200 {
				continue
			}
			p = &paramStat{actors: map[string]struct{}{}, kinds: map[string]int{}, negative: set{}}
			p.Open = prose(f.Name)
			r.params[key] = p
		}
		p.n++
		if len(p.actors) < actorSetCap {
			p.actors[actor] = struct{}{}
		}
		k := kindOf(f)
		p.kinds[k]++
		p.maxLen = max(p.maxLen, len(f.Norm.Text))
		if f.Kind == "" || f.Kind == "string" {
			p.choices.learn(strings.TrimSpace(f.Norm.Text), network, p.closed())
		}
		if k == "int" || k == "float" {
			if v, err := strconv.ParseFloat(strings.TrimSpace(f.Norm.Text), 64); err == nil {
				p.high.add(network, v, larger)
				if v > 0 {
					p.low.add(network, v, smaller)
				} else if v < 0 {
					p.negative.add(network, 3)
				}
			}
		}
	}
}

// bodyKind says what a request carries in its body, or "" for a request that
// has no body or does not say what it is.
func bodyKind(q *inspect.Request) string {
	switch q.Method {
	case "GET", "HEAD", "OPTIONS", "TRACE":
		return ""
	}
	ct, _, _ := strings.Cut(strings.ToLower(q.Header.Get("Content-Type")), ";")
	switch ct = strings.TrimSpace(ct); {
	case ct == "":
		return ""
	case ct == "application/json" || ct == "text/json" || strings.HasSuffix(ct, "+json"):
		return "json"
	case strings.Contains(ct, "xml"):
		return "xml"
	case ct == "application/x-www-form-urlencoded":
		return "form"
	case strings.HasPrefix(ct, "multipart/"):
		return "multipart"
	case strings.HasPrefix(ct, "text/"):
		return "text"
	}
	return "other"
}

func (r *routeStat) learnBody(kind string) {
	if kind == "" || len(r.bodies) >= 8 && r.bodies[kind] == 0 {
		return
	}
	if r.bodies == nil {
		r.bodies = map[string]int{}
	}
	r.bodies[kind]++
}

// oddBody reports a kind of body that this route practically never gets, and the
// one it always gets. Browsers and apps do not change the type of a body. A tool
// that wants to get past a filter written for JSON, or to reach an XML parser
// that the application keeps for something else, does.
func (r *routeStat) oddBody(kind string) (usual string, odd bool) {
	total, top := 0, 0
	for k, n := range r.bodies {
		total += n
		if n > top {
			usual, top = k, n
		}
	}
	return usual, total >= 30 && top*100 >= total*95 && usual != kind && r.bodies[kind]*100 <= total
}

// shapeSignals notices a request that is built differently from all the others
// of its route. Alone it only says that something is new, so the confidence is
// low: it makes other evidence weigh more.
func (t *Tracker) shapeSignals(r *routeStat, v *Visit, route string, add func(core.Signal)) {
	if kind := bodyKind(v.Req); kind != "" && r.mature() {
		if usual, odd := r.oddBody(kind); odd {
			conf, method := .4, "evasion"
			if kind == "xml" {
				conf, method = .5, "xxe"
			}
			add(bsig("profile.content-type", method, core.FamProfile, conf, "header:Content-Type", fmt.Sprintf("%s body, always %s before", kind, usual)))
		}
	}
	// A path that has only ever been used with another method. The request is
	// new, so the route of its own is not known: look at its neighbours.
	m := v.Req.Method
	if m != "POST" && m != "PUT" && m != "PATCH" && m != "DELETE" {
		return
	}
	if own := t.routes[route]; own != nil && own.n >= 2 {
		return
	}
	path, _ := strings.CutPrefix(route, m+" ")
	for _, o := range [...]string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
		if s := t.routes[o+" "+path]; o != m && s != nil && s.mature() {
			add(bsig("profile.method-swap", "bfla", core.FamProfile, .4, "method", fmt.Sprintf("%s here, only %s before", m, o)))
			return
		}
	}
}
