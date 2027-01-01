package behaviour

import (
	"cmp"
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/inspect"
)

// Sequential change detection (CUSUM). Every *distinct* resource an actor tries
// moves the score by a log-likelihood ratio: up when it failed, down when it
// worked, never below zero. Time does not appear in the formula, so sending one
// probe per minute buys an attacker nothing.
//
// The model: a normal client fails on at most 20% of distinct resources, a
// scanner on at least 80%. For that model a threshold h gives an average of at
// least e^h observations between false alarms (Lorden's bound).
const (
	benignFail  = 0.2
	scannerFail = 0.8
	cusumLimit  = 9.2 // e^9.2 is about 9,900 distinct resources per false alarm
)

var (
	stepFail = math.Log(scannerFail / benignFail)             // +1.386
	stepOK   = math.Log((1 - scannerFail) / (1 - benignFail)) // -1.386
)

type cusum struct{ s float64 }

func (c *cusum) add(fail bool, weight float64) {
	step := stepOK
	if fail {
		step = stepFail
	}
	c.s = max(0, c.s+step*weight)
}

// confidence is 0 below the limit and grows slowly above it.
func (c *cusum) confidence(limit float64) float64 {
	if c.s < limit {
		return 0
	}
	return min(.92, .78+(c.s-limit)*.01)
}

type set map[string]struct{}

// clip shortens a value that a visitor chose before it is remembered. Without it
// one visitor could fill the memory with long paths. The hash keeps different
// values different.
func clip(s string) string {
	const keep = 96
	if len(s) <= keep {
		return s
	}
	h := sha256.Sum256([]byte(s))
	return strings.ToValidUTF8(s[:keep-20], "") + "~" + hex.EncodeToString(h[:8])
}

func (s set) add(k string, limit int) (fresh bool) {
	if _, ok := s[k]; ok || len(s) >= limit {
		return false
	}
	s[k] = struct{}{}
	return true
}

func (s set) trim(n int) {
	for k := range s {
		if len(s) <= n {
			return
		}
		delete(s, k)
	}
}

type actor struct {
	key         string
	home        *list.List // strangers or regulars
	first, last time.Time
	reqs, clean int
	denied      int
	refused     time.Time // the last refusal that counts against the visitor
	excused     int       // refusals that do not count, since excusedOn
	excusedOn   time.Time
	risk        float64
	scan, priv  cusum
	login       cusum
	seen        set
	carries     set // sessions, up to a few
	novel, hits int // pages that nobody knew and that were missing; pages that worked
	xff, fps    set
	claims      int // requests with an address of their own in X-Forwarded-For
	variants    map[string]set
	unknown     map[string]*guesses // by route
	foreign     set
	proven      set            // foreign objects opened by a known account
	ids         map[string]set // route -> object ids (private routes)
	userFails   map[string]tries
	secrets     map[uint64]string // password -> the first account it was tried on
	users       set
	inflight    map[string]int
	probes      map[string]time.Time // rule -> last request that touched it
	oddities    map[string]time.Time // the same for the structure of requests
	trials      map[string]*trial    // route and field -> what was refused there
	declined    map[string]tries     // route -> how often the application itself said no
	scripts     set                  // script files, and how many...
	maps        int                  // ...of them hold source code
	sights      int                  // pictures, styles and fonts
	tokens      float64
	refill      time.Time
}

// Config tunes the tracker.
type Config struct {
	MaxActors  int     `json:"max_actors"`
	LoginPaths string  `json:"login_paths"` // regular expression
	RPS        float64 `json:"rps"`         // per actor; only slows down, never blocks
	Burst      float64 `json:"burst"`
}

// Tracker is safe for concurrent use. Memory is bounded: least recently seen
// actors are dropped first, and those who came once before those who come often.
type Tracker struct {
	mu        sync.Mutex
	cfg       Config
	now       core.Clock
	loginRE   *regexp.Regexp
	actors    map[string]*list.Element
	strangers *list.List
	regulars  *list.List // a flood of newcomers must not make Tameng forget them
	sessions  map[string]*crowd
	doors     map[string]door // by login path
	routes    map[string]*routeStat
	children  map[string]map[string]struct{}
	broken    map[string]set // path -> trusted actors that also got a 404 there
	closed    map[string]set // function -> trusted actors that were not allowed to use it either
	swarm     swarm
	victims   map[string]*victim   // username pseudonym -> actors failing on it
	objects   int                  // on all shelves
	names     map[string]bool      // field name -> it names a record
	accounts  map[string]string    // session -> account, as reported by the application
	staff     map[string]time.Time // identities an operator allowed to open others' records
	texts     texts
	asks      map[string]bool // routes on which the application said that its own safeguard refused
}

type victim struct {
	actors set
	since  time.Time
}

// Validate checks what could otherwise only fail at the start.
func (c Config) Validate() error {
	if _, err := regexp.Compile(c.LoginPaths); err != nil {
		return fmt.Errorf("behaviour.login_paths: %w", err)
	}
	if c.MaxActors < 0 || c.RPS < 0 || c.Burst < 0 {
		return errors.New("behaviour: max_actors, rps and burst must not be negative; 0 means the default")
	}
	return nil
}

// New builds a Tracker. An invalid login pattern is reported, not ignored.
func New(cfg Config, now core.Clock) (*Tracker, error) {
	if cfg.MaxActors <= 0 {
		cfg.MaxActors = 50000
	}
	if cfg.LoginPaths == "" {
		cfg.LoginPaths = `(?:^|/)(?:(?:user|do|wp|customer|member|admin|account)?[-_]?(?:log|sign)[-_]?in|masuk|auth|authenticate|authentication|tokens?|sessions?|otp|verify[-_]?otp|(?:reset|forgot)[-_]?password|j_(?:spring_)?security_check)(?:\.\w{2,5})?$`
	}
	if cfg.RPS <= 0 {
		cfg.RPS = 25
	}
	if cfg.Burst <= 0 {
		cfg.Burst = 120
	}
	re, err := regexp.Compile(cfg.LoginPaths)
	if err != nil {
		return nil, fmt.Errorf("login_paths: %w", err)
	}
	return &Tracker{cfg: cfg, now: now, loginRE: re, actors: map[string]*list.Element{}, strangers: list.New(), regulars: list.New(),
		sessions: map[string]*crowd{}, doors: map[string]door{}, routes: map[string]*routeStat{}, children: map[string]map[string]struct{}{},
		broken: map[string]set{}, closed: map[string]set{}, swarm: swarm{missing: map[string]time.Time{}, strays: map[string]time.Time{}},
		names: map[string]bool{}, victims: map[string]*victim{}, accounts: map[string]string{}, staff: map[string]time.Time{}, asks: map[string]bool{}}, nil
}

// Visit describes one request to the tracker. All identifiers are pseudonyms.
type Visit struct {
	Client   string   // address + client fingerprint: the narrow identity
	Address  string   // address alone: catches clients that rotate fingerprints
	Session  string   // "" when anonymous
	Account  string   // pseudonym of a token subject, if the session carries one
	Staff    bool     // allowed to open records of others
	Print    uint32   // hash of the browser alone...
	Net      uint32   // ...and of the network, to notice a session that many people share
	XFF      string   // pseudonym of a spoofed X-Forwarded-For, if any
	User     string   // pseudonym of the username in a login attempt
	Secret   uint64   // keyed hash of the password, comparable for one address only; 0 for none
	Nameless bool     // a login without a name that Tameng can read; User stands for all of them
	Basic    bool     // the login came with an ordinary request, in a header
	Form     bool     // the login was sent as a form
	BodyKey  string   // pseudonym of method+path+body for state-changing requests
	Probes   []string // rules that the content of the request touched, strongest first
	Oddities []string // the same for its structure, such as text that is encoded twice
	Req      *inspect.Request
	Token    bool     // the session stands in a header, where apps send one key for everybody
	moved    bool     // the session belongs to another browser in another network
	habit    bool     // touches only rules that this visitor touched before
	records  []record // what the request opens
}

func (t *Tracker) get(key string) *actor {
	if e, ok := t.actors[key]; ok {
		a := e.Value.(*actor)
		a.home.MoveToFront(e)
		return a
	}
	now := t.now()
	a := &actor{key: key, home: t.strangers, first: now, seen: set{}, xff: set{}, fps: set{}, variants: map[string]set{}, unknown: map[string]*guesses{},
		foreign: set{}, proven: set{}, ids: map[string]set{}, userFails: map[string]tries{}, users: set{}, inflight: map[string]int{}, tokens: t.cfg.Burst, refill: now}
	t.actors[key] = t.strangers.PushFront(a)
	for len(t.actors) > t.cfg.MaxActors {
		// Strangers keep a fifth of the room, or a site with many regular users
		// would forget every newcomer at once, attackers included.
		from := t.regulars
		if t.strangers.Len() > t.cfg.MaxActors/5 || from.Len() == 0 {
			from = t.strangers
		}
		t.drop(from.Back())
	}
	return a
}

func (t *Tracker) drop(e *list.Element) {
	a := e.Value.(*actor)
	a.home.Remove(e)
	delete(t.actors, a.key)
}

// settle keeps somebody who comes often longer in memory than those who came
// once.
func (t *Tracker) settle(a *actor) {
	if a.home == t.regulars {
		return
	}
	a.home.Remove(t.actors[a.key])
	a.home = t.regulars
	t.actors[a.key] = t.regulars.PushFront(a)
}

// tries counts failed logins. Half of them are forgotten within a day, so that a
// few mistakes a week never add up, while somebody who guesses once an hour is
// still noticed.
type tries struct {
	n    float64
	at   time.Time
	last uint64 // the last password that was not clearly refused
}

func (t tries) left(now time.Time) float64 { return t.n * decay(now.Sub(t.at), 24*time.Hour) }

func (a *actor) failed(user string, weight float64, now time.Time) {
	if old, known := a.userFails[user]; known || len(a.userFails) < 4096 {
		a.userFails[user] = tries{old.left(now) + weight, now, old.last}
	}
}

// attempt counts a login. Many sites say that it failed in a way that only their
// own pages understand. But whoever was let in has no reason to try another
// password, so a different one proves that the one before was wrong. A success
// takes only half a failure back when it was claimed before, or everything could
// be sent twice to stay unnoticed.
func (a *actor) attempt(user string, secret uint64, failed, ok bool, now time.Time) {
	old, known := a.userFails[user]
	if !known && len(a.userFails) >= 4096 || !failed && !ok && secret == 0 {
		return
	}
	x := tries{old.left(now), now, old.last}
	switch {
	case failed:
		x.n++
	case secret != 0 && x.last != 0 && x.last != secret:
		x.n, x.last = x.n+1, secret
	case !ok:
		x.last = secret
	case x.last == 0:
		x.n, x.last = 0, secret
	default:
		x.n = max(0, x.n-.5)
	}
	if x.n == 0 && x.last == 0 {
		delete(a.userFails, user)
		return
	}
	a.userFails[user] = x
}

// reuses reports whether a password was already tried on another account.
func (a *actor) reuses(secret uint64, user string) bool {
	if secret == 0 {
		return false
	}
	first, known := a.secrets[secret]
	if !known && len(a.secrets) < 256 {
		if a.secrets == nil {
			a.secrets = map[uint64]string{}
		}
		a.secrets[secret] = user
	}
	return known && first != user
}

// A door is what is known about the answers of a login page.
type door struct {
	redirects int // logins that led to another page
	pages     int // logins that were answered with a page that asks for no password
}

// guessed is how many logins failed on an account, rounded.
func (a *actor) guessed(user string, now time.Time) int {
	return int(math.Round(a.userFails[user].left(now)))
}

func (t *Tracker) route(name string) *routeStat {
	r := t.routes[name]
	if r == nil {
		if len(t.routes) >= 5000 {
			return newRoute() // not stored: a path flood must not exhaust memory
		}
		r = newRoute()
		t.routes[name] = r
	}
	return r
}

// trusted actors have an established clean history. Only they train profiles
// and count as evidence that a rule misfires. A refusal costs this for a day.
func (a *actor) trusted(now time.Time) bool {
	return a.clean >= 20 && now.Sub(a.first) >= 10*time.Minute && (a.refused.IsZero() || now.Sub(a.refused) > 24*time.Hour) &&
		a.risk*decay(now.Sub(a.last), riskHalf) < .3
}

// riskHalf is the time in which half of a suspicion is forgotten.
const riskHalf = 6 * time.Hour

// maxExcused is how many refusals a day are not held against an established
// visitor when the cause lies elsewhere: a rule that hits many of them, or a
// page of another site that made the browser send the request.
const maxExcused = 10

func (a *actor) excuse(now time.Time) bool {
	if now.Sub(a.excusedOn) > 24*time.Hour {
		a.excusedOn, a.excused = now, 0
	}
	a.excused++
	return a.excused <= maxExcused
}

// A crowd is who sends one session value. The key that every copy of a mobile
// app carries looks like a session, but it identifies nobody: to block it would
// lock everybody out, and records opened with it have no owner.
type crowd struct {
	since        time.Time
	prints       [crowdPrints]uint32
	nets         [crowdNets]uint32
	nPrint, nNet uint8
	before       bool // it was shared on the day before

	home   uint32    // the browser that uses it...
	steady int       // ...and for how many requests in a row
	last   time.Time // when it did
	thief  [2]uint32 // another browser in another network that began to use it meanwhile
}

const (
	crowdPrints = 5  // different browsers...
	crowdNets   = 12 // ...or networks within a day; somebody who travels has a few
	maxSessions = 100_000
)

func (c *crowd) shared() bool { return c.before || c.nPrint >= crowdPrints || c.nNet >= crowdNets }

// share notes who sent the session of a visit and reports whether many do.
func (t *Tracker) share(v *Visit, now time.Time) bool {
	if v.Session == "" {
		return false
	}
	c := t.sessions[v.Session]
	if c == nil {
		if len(t.sessions) >= maxSessions {
			for k := range t.sessions { // forget any one; a session in use comes back
				delete(t.sessions, k)
				break
			}
		}
		c = &crowd{since: now}
		t.sessions[v.Session] = c
	}
	if now.Sub(c.since) > 24*time.Hour {
		*c = crowd{since: now, before: c.shared() && now.Sub(c.since) < 48*time.Hour}
	}
	v.moved = c.moves(v, now)
	if n := c.nPrint; n < crowdPrints && !slices.Contains(c.prints[:n], v.Print) {
		c.prints[n] = v.Print
		c.nPrint++
	}
	if n := c.nNet; n < crowdNets && !slices.Contains(c.nets[:n], v.Net) {
		c.nets[n] = v.Net
		c.nNet++
	}
	return c.shared()
}

const (
	steadyFrom = 10               // requests after which a session belongs to a browser
	meanwhile  = 10 * time.Minute // in which that browser was still in use
	carrier    = 5                // sessions that one client sends before it is taken for a server of the application
)

// steady reports whether a session has been used by one browser for a while. The
// caller holds the lock.
func (t *Tracker) steady(session string) bool {
	c := t.sessions[session]
	return c != nil && c.steady >= steadyFrom
}

// moves reports whether a session is used by a new browser in a new network while
// the browser that it belongs to is still in use. A phone that leaves the house
// changes the network and keeps the browser, an update changes the browser and
// keeps the network. Both at once, within minutes, is what a copied cookie looks
// like.
func (c *crowd) moves(v *Visit, now time.Time) bool {
	switch {
	case v.Print == c.home || c.home == 0:
		c.home, c.last = v.Print, now
		c.steady++
		return false
	case c.thief == [2]uint32{v.Print, v.Net}:
		return true
	case c.steady < steadyFrom:
		c.home, c.steady, c.last = v.Print, 1, now
		return false
	case now.Sub(c.last) > meanwhile || slices.Contains(c.prints[:c.nPrint], v.Print) || slices.Contains(c.nets[:c.nNet], v.Net):
		return false
	}
	c.thief = [2]uint32{v.Print, v.Net}
	return true
}

// SharedSession reports whether many people send this session value.
func (t *Tracker) SharedSession(session string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.sessions[session]
	return c != nil && c.shared()
}

// Shared reports whether several established users use this address.
func (t *Tracker) Shared(address string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.actors[address]
	return ok && t.neighbours(e.Value.(*actor)) >= 2
}

// Established reports whether a client has a clean history.
func (t *Tracker) Established(client string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.actors[client]
	return ok && e.Value.(*actor).trusted(t.now())
}

// Odd summarises an actor that no rule stopped, for the AI auditor. It holds
// counts and pseudonyms only.
type Odd struct {
	Actor         string  `json:"actor"`
	Requests      int     `json:"requests"`
	DistinctPaths int     `json:"distinct_paths"`
	ScanScore     float64 `json:"scan_score"`
	LoginAccounts int     `json:"login_accounts"`
	UnknownParams int     `json:"unknown_params"`
	ForeignIDs    int     `json:"foreign_objects"`
	Fingerprints  int     `json:"fingerprints"`
	Risk          float64 `json:"risk"`
	Minutes       float64 `json:"minutes_active"`
	oddness       float64
}

// Quiet returns up to n actors that look unusual yet stayed below every
// threshold: the candidates for a false negative.
func (t *Tracker) Quiet(n int) []Odd {
	out := t.unusual()
	// After the lock, which every request needs. Stable: equals keep their order.
	slices.SortStableFunc(out, func(a, b Odd) int { return cmp.Compare(b.oddness, a.oddness) })
	return out[:min(n, len(out))]
}

// unusual collects the candidates of Quiet.
func (t *Tracker) unusual() []Odd {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []Odd
	quiet := func(a *actor) {
		if a.denied > 0 || a.reqs < 5 {
			return
		}
		unk := 0
		for _, u := range a.unknown {
			unk += u.count()
		}
		o := Odd{Actor: a.key, Requests: a.reqs, DistinctPaths: len(a.seen), ScanScore: round(a.scan.s), LoginAccounts: len(a.users),
			UnknownParams: unk, ForeignIDs: len(a.foreign), Fingerprints: len(a.fps), Risk: round(a.risk), Minutes: round(a.last.Sub(a.first).Minutes())}
		o.oddness = a.scan.s/cusumLimit + a.login.s/cusumLimit + float64(unk)/12 + float64(len(a.foreign))/2 + a.risk
		if o.oddness >= .4 {
			out = append(out, o)
		}
	}
	for _, l := range []*list.List{t.strangers, t.regulars} {
		for e, n := l.Front(), 0; e != nil && n < 25000 && len(out) < 5000; e, n = e.Next(), n+1 {
			quiet(e.Value.(*actor))
		}
	}
	return out
}

func round(f float64) float64 { return math.Round(f*100) / 100 }

func (t *Tracker) withAccounts(keys []string) []string {
	out := append([]string(nil), keys...)
	for _, k := range keys {
		if a := t.accounts[k]; a != "" {
			out = append(out, a)
		}
	}
	return out
}

// Forgive clears an actor after a confirmed false positive.
func (t *Tracker) Forgive(keys ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, k := range t.withAccounts(keys) {
		if e, ok := t.actors[k]; ok {
			t.drop(e)
		}
	}
}

// Stats is shown on the dashboard.
func (t *Tracker) Stats() (actors, routes, mature int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, r := range t.routes {
		if r.mature() {
			mature++
		}
	}
	return len(t.actors), len(t.routes), mature
}

// Cool lowers the counters of an actor that was just blocked. Without it the
// score would still be over the limit when the block expires and the actor
// would never get out, which is wrong for a false positive.
func (t *Tracker) Cool(keys ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, k := range t.withAccounts(keys) {
		e, ok := t.actors[k]
		if !ok {
			continue
		}
		a := e.Value.(*actor)
		for _, c := range []*cusum{&a.scan, &a.priv, &a.login} {
			c.s = min(c.s, cusumLimit/2)
		}
		for u, n := range a.userFails {
			a.userFails[u] = tries{min(n.left(t.now()), 3), t.now(), n.last}
		}
		a.unknown, a.variants, a.ids, a.xff = map[string]*guesses{}, map[string]set{}, map[string]set{}, set{}
		// Two records of others stay on the account, so that the block is not paid
		// for with new ones. Everything that belongs to it still opens.
		a.foreign.trim(2)
		a.proven.trim(2)
		a.claims = 0
		a.risk = min(a.risk, .4)
	}
}

// IsLogin reports whether a canonical path is a login endpoint.
func (t *Tracker) IsLogin(path string) bool { return t.loginRE.MatchString(path) }

// reMatrix finds matrix parameters and whatever follows an encoded question
// mark. They are data, not another spelling of the path; the misleading ones are
// reported as path.trick.
var reMatrix = regexp.MustCompile(`(?i)(?:;|%3b)[^/]*|%(?:3f|23).*`)
