// Package guard is the reverse proxy: it collects evidence about each request,
// asks package decide what to do, does it, and reports the result.
package guard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"github.com/rahuljoshua77/tameng/internal/edge"
	"github.com/rahuljoshua77/tameng/internal/heal"
	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/logs"
	"github.com/rahuljoshua77/tameng/internal/protect"
	"github.com/rahuljoshua77/tameng/internal/remote"
)

// settings can change while running.
type settings struct {
	enforce  bool
	puzzle   string // off | suspicious | always
	app      inspect.Options
	trusted  []netip.Prefix
	allow    []netip.Prefix
	sessions []string
	inspectN int
	maxBody  int64
	pii      int
	decoys   bool
	traps    map[string]bool // paths that only somebody who took the site apart knows
	// what is forwarded without protection, in lower case
	skipHosts, skipPaths []string
	capture              capture
	on                   *protect.Switches // which parts of the protection count, nil for all
	maze                 config.Maze
	plan                 *mazePlan // the rules of the maze, ready to be asked
	waiting              config.WaitingRoom
	signIn               config.SignIn
	clientIP             string // header in which the proxy in front names the visitor, "" for X-Forwarded-For
}

// Counters are shown on the dashboard and at /metrics.
type Counters struct {
	Requests, Allowed, Observed, Slowed, Denied, Blocked, Withheld, Decoys, Failures, Upstream5xx atomic.Int64
	Challenged, Solved, Witnessed                                                                 atomic.Int64
	Sessions, Identified, Logins                                                                  atomic.Int64 // for the setup page
	Trapped, Mazed, Waited                                                                        atomic.Int64 // visitors caught in the maze, and the pages that they were given
}

// Seen is a judged request in readable form, for the Tameng server.
type Seen struct {
	Time       time.Time
	IP         string
	Method     string
	Host       string
	Path       string // without the query, which may hold secrets
	Agent      string
	Status     int
	Attack     string
	Rule       string
	Confidence float64
	Decision   string
	Evidence   string
	Reference  string
}

// Guard implements http.Handler.
type Guard struct {
	set      atomic.Pointer[settings]
	priv     *core.Privacy
	brain    *brain.Brain
	log      *journal.Journal
	proxy    *httputil.ReverseProxy
	Upstream *heal.Breaker
	now      core.Clock
	sleep    func(context.Context, time.Duration)
	sleeping atomic.Int64
	Count    Counters
	Idle     time.Duration // see defaultIdle; change it before serving only
	Inspect  Histogram     // time spent judging requests
	Answers  Histogram     // time spent reading responses for leaks
	Series   Series
	unlisted atomic.Pointer[string]
	known    atomic.Pointer[inspect.RuleSet]
	maze     mazeState
	intel    mazeIntel // what is known about the visitors of the maze
	conf     mazeConfig
	parts    protectionConfig
	waiting  waitingRoom
	checking chan struct{}    // passwords that are compared right now
	rates    *inspect.Limiter // counts for the rules that have a limit
	suspects atomic.Pointer[netSet]
	feedMu   sync.Mutex
	feeds    feeds
	fetcher  *remote.Fetcher
	started  time.Time
	exports  exports
	Logs     *logs.Reader // what other programs write, nil for nothing
	// OnBlock is told about every new block with the address in readable form.
	// Set it before serving only; the gateway itself leaves it empty.
	OnBlock func(netip.Addr, decide.BlockEntry)
	// OnSeen is told about every judged request, and Elsewhere is asked whether
	// the Tameng server wants an address to be refused. Both see the readable
	// address, so they are only set when the operator has connected a server.
	OnSeen    func(Seen)
	Elsewhere func(netip.Addr) (until time.Time, blocked bool)
	crawlers  *crawlers
	scripts   scripts
}

// tally counts a request in the totals and in the charts.
func (g *Guard) tally(total *atomic.Int64, k Kind) {
	total.Add(1)
	g.Series.add(g.now(), k)
}

// outcome counts what was decided about a request.
func (g *Guard) outcome(a decide.Action) {
	switch a {
	case decide.Allow:
		g.Count.Allowed.Add(1)
	case decide.Observe:
		g.tally(&g.Count.Observed, Recorded)
	case decide.Slow:
		g.tally(&g.Count.Slowed, Delayed)
	case decide.Deny:
		g.tally(&g.Count.Denied, Refused)
	case decide.Block:
		g.tally(&g.Count.Blocked, Blocked)
	}
}

// UnlistedProxy names an internal machine that forwards requests for others but
// is missing from trusted_proxies, or "". All its visitors look like one.
func (g *Guard) UnlistedProxy() string {
	if p := g.unlisted.Load(); p != nil {
		return *p
	}
	return ""
}

// New builds the gateway around an already wired brain.
func New(cfg config.Config, priv *core.Privacy, b *brain.Brain, log *journal.Journal, now core.Clock) (*Guard, error) {
	up, err := url.Parse(cfg.Upstream)
	if err != nil {
		return nil, err
	}
	g := &Guard{priv: priv, brain: b, log: log, now: now, rates: inspect.NewLimiter(now), checking: make(chan struct{}, 2), started: now(), Idle: defaultIdle,
		Upstream: heal.NewBreaker(now, 5, 5*time.Second, 15*time.Second, 30*time.Second)}
	g.sleep = func(ctx context.Context, d time.Duration) {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
		case <-t.C:
		}
	}
	if err := g.Apply(cfg); err != nil {
		return nil, err
	}
	b.Forgiven = g.mazeRelease
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // the upstream is ours; never route it through an environment proxy
	tr.DisableCompression = true
	tr.MaxIdleConnsPerHost = 128
	tr.ResponseHeaderTimeout = time.Duration(cfg.UpstreamTimeout) * time.Second
	g.proxy = &httputil.ReverseProxy{
		Transport:  tr,
		BufferPool: &buffers{},
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(up)
			r.Out.Host = r.In.Host
			// ReverseProxy drops parameters like "q=100%" or "a=1;b=2", for proxies
			// that inspect only what Go can parse. Tameng inspects the raw query.
			r.Out.URL.RawQuery = r.In.URL.RawQuery
			st := stateOf(r.In.Context())
			if !st.peerTrusted {
				for _, h := range inspect.StripFromUntrusted() {
					delete(r.Out.Header, h)
				}
			}
			believable(r.Out.Header, st, r.In.Host, scheme(r.In, st.peerTrusted))
			dropAliases(r.Out.Header)
			r.Out.Header.Del(UserHeader)
			if st.user != "" {
				r.Out.Header.Set(UserHeader, st.user)
			}
			r.Out.Trailer = nil // read after the decision, and hardly any application expects them
			r.Out.Header.Set("X-Forwarded-For", st.ip)
			r.Out.Header.Set("X-Forwarded-Host", r.In.Host)
			r.Out.Header.Set("X-Forwarded-Proto", scheme(r.In, st.peerTrusted))
			r.Out.Header.Set("X-Request-Id", st.ref)
			// Only encodings the response inspection can read.
			if strings.Contains(r.In.Header.Get("Accept-Encoding"), "gzip") {
				r.Out.Header.Set("Accept-Encoding", "gzip")
			} else {
				r.Out.Header.Del("Accept-Encoding")
			}
		},
		ModifyResponse: g.response,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			st := stateOf(r.Context())
			var tooBig *http.MaxBytesError
			switch {
			case errors.Is(err, errLate):
				g.Upstream.Cancel()
				st.status, st.cut = http.StatusForbidden, true
			case errors.As(err, &tooBig):
				g.Upstream.Cancel()
				st.status = http.StatusRequestEntityTooLarge
			case st.body != nil && st.body.failed != nil, errors.Is(err, context.Canceled):
				g.Upstream.Cancel()
				st.status = 499 // the visitor went away
			case unreachable(err):
				g.Upstream.Fail("no connection to the application", false, 0)
				g.tally(&g.Count.Upstream5xx, Errors)
				st.status = http.StatusBadGateway
			default:
				g.Upstream.OK()
				g.tally(&g.Count.Upstream5xx, Errors)
				st.status = http.StatusBadGateway
				if timedOut(err) {
					st.status = http.StatusGatewayTimeout
				}
				slog.Warn("the application broke off a request", "ref", st.ref, "error", err)
			}
			g.page(w, r, max(400, st.status), st.ref)
		},
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
	}
	return g, nil
}

// believable corrects what a visitor behind a trusted proxy claims. Most proxies
// pass on every header that they do not set themselves.
func believable(h http.Header, st *state, host, scheme string) {
	for _, name := range inspect.NeverForwarded() {
		if !slices.ContainsFunc(st.set.app.ProxyHeaders, func(x string) bool { return strings.EqualFold(x, name) }) {
			delete(h, name)
		}
	}
	for _, name := range inspect.AddressHeaders() {
		if inspect.First(h, name) != "" {
			h.Set(name, st.ip)
		}
	}
	if h.Get("Forwarded") != "" {
		ip := st.ip
		if strings.Contains(ip, ":") {
			ip = `"[` + ip + `]"`
		}
		h.Set("Forwarded", fmt.Sprintf("for=%s;host=%q;proto=%s", ip, host, scheme))
	}
}

// ours are headers that an application believes because the gateway sets them.
var ours = func() map[string]bool {
	m := map[string]bool{"X-Forwarded-Host": true, "X-Request-Id": true, AccountHeader: true, UserHeader: true,
		"Content-Type": true, "Content-Length": true, "Transfer-Encoding": true, "Host": true}
	for _, h := range inspect.StripFromUntrusted() {
		m[h] = true
	}
	return m
}()

// dropAliases removes headers such as X_Forwarded_For. CGI, PHP, Python and Ruby
// turn both spellings into the same variable, and which one wins is chance. Not
// every proxy removes them, so this holds for trusted ones too.
func dropAliases(h http.Header) {
	for name := range h {
		if strings.Contains(name, "_") {
			if plain := http.CanonicalHeaderKey(strings.ReplaceAll(name, "_", "-")); ours[plain] || h[plain] != nil {
				delete(h, name)
			}
		}
	}
}

// Apply swaps the runtime settings. An invalid configuration changes nothing.
func (g *Guard) Apply(cfg config.Config) error {
	s := &settings{enforce: cfg.Mode == "enforce", puzzle: cfg.Challenge, app: cfg.App, sessions: cfg.SessionCookies, inspectN: cfg.InspectBytes, maxBody: cfg.MaxBodyBytes, pii: cfg.PIILimit, decoys: cfg.Decoys, traps: map[string]bool{}, capture: newCapture(cfg.Capture), clientIP: cfg.ClientIPHeader, waiting: cfg.WaitingRoom, signIn: cfg.SignIn}
	for _, h := range cfg.Exclude.Hosts {
		s.skipHosts = append(s.skipHosts, strings.ToLower(h))
	}
	for _, p := range cfg.Exclude.Paths {
		s.skipPaths = append(s.skipPaths, trimSlash(strings.ToLower(p)))
	}
	for _, p := range cfg.DecoyPaths {
		s.traps[inspect.CanonicalPath(p)] = true
	}
	for _, p := range cfg.TrustedProxies {
		x, err := config.ParsePrefix(p)
		if err != nil {
			return err
		}
		s.trusted = append(s.trusted, x)
	}
	for _, a := range cfg.AllowNetworks {
		x, err := config.ParsePrefix(a.CIDR)
		if err != nil {
			return err
		}
		s.allow = append(s.allow, x)
	}
	if _, err := planMaze(cfg.Maze); err != nil {
		return err
	}
	if err := g.follow(cfg); err != nil {
		return err
	}
	if g.exports.edge == nil {
		g.exports.edge = edge.New(cfg.Connectors)
	}
	g.exports.use(cfg.Blocklists)
	g.conf.mu.Lock()
	defer g.conf.mu.Unlock()
	s.maze, s.plan = g.mazeConfigured(cfg)
	s.on = g.protectionConfigured(cfg).Compile()
	g.set.Store(s)
	g.unlisted.Store(nil)
	g.brain.Enforce.Observing(!s.enforce)
	return nil
}

// Enforcing reports the current mode.
func (g *Guard) Enforcing() bool { return g.set.Load().enforce }

// SetMode switches between observe and enforce at runtime.
func (g *Guard) SetMode(enforce bool) {
	g.conf.mu.Lock()
	defer g.conf.mu.Unlock()
	s := *g.set.Load()
	s.enforce = enforce
	g.set.Store(&s)
	g.brain.Enforce.Observing(!enforce)
}

// Started is when this process began.
func (g *Guard) Started() time.Time { return g.started }

type state struct {
	ref         string
	ip          string
	host        string
	peerTrusted bool
	who         decide.Who
	hold        bool   // read the response before sending it
	listed      bool   // the address is on a list of suspicious ones
	secret      bool   // the path names a file that must not be public
	answer      []byte // the beginning of an answer that was held back for inspection
	login       bool   // an attempt to log in, wherever it happened
	passed      bool   // the browser has solved a puzzle
	robot       bool   // the browser says that a program steers it
	place       string // in the waiting room
	user        string // who has signed in at the gateway
	known       string // the same, or who had until the time was over
	own         bool   // the gateway answered, and nobody knows what the application would have said
	crawler     int8   // 1: really a search engine, -1: only pretends to be one
	exempt      bool   // from a network that the operator allowed
	excluded    bool   // a host or path that the operator left out of the protection
	hearsay     bool   // the sender may be forged
	token       bool   // the session stands in a header instead of a cookie
	print, net  uint32
	disputed    string // a second address for the same request, which only the visitor can have sent
	location    string // where the application redirects to
	html        bool   // the application answered with a page
	path        string
	decoy       string // the decoy credential that the visitor used
	rule        string // the rule of the maze that caught the visitor
	profile     string // and what the maze looks like for it
	visit       *behaviour.Visit
	found       []core.Signal // what spoke against the request
	sent        time.Time     // when the application got it...
	took        time.Duration // ...and how long the answer took
	set         *settings
	status      int
	respSignals []core.Signal
	leaked      bool
	declined    bool // by the application itself
	withheld    bool
	baited      bool // the answer was a decoy, or Tameng said "not found"
	cleaned     bool // the visitor got a neutral error page instead of the one with details
	tee         *teeBody
	body        *inbound
	encoding    string
	late        atomic.Pointer[judgement] // an attack behind the inspected prefix
	cut         bool                      // the application did not get the whole body
	req         *http.Request             // as received, for capture
	prefix      []byte                    // the beginning of its body, for capture
	partial     bool                      // there is more body than the prefix
}

type ctxKey struct{}

func stateOf(ctx context.Context) *state { return ctx.Value(ctxKey{}).(*state) }

func (g *Guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s := g.set.Load()
	g.tally(&g.Count.Requests, All)
	st := &state{ref: core.NewRef(), set: s}
	ip, peerTrusted := clientIP(r, s.trusted, s.clientIP)
	st.ip, st.peerTrusted = ip.String(), peerTrusted
	if !peerTrusted && (ip.IsPrivate() || ip.IsLoopback()) && r.Header.Get("X-Forwarded-For") != "" && g.unlisted.Load() == nil {
		g.unlisted.Store(&st.ip)
	}
	g.identify(r, st, ip)
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, st))
	st.exempt = inAny(ip, s.allow)
	// A body that is slow to come may not hold a request for ever. The answers
	// below read it too, some themselves, the others when the server drops the rest.
	rc := http.NewResponseController(w)
	if r.Body != nil && r.Body != http.NoBody {
		_ = rc.SetReadDeadline(time.Now().Add(g.Idle))
	}
	st.excluded = s.unprotected(r.Host, r.URL)
	// A visitor in the maze never sees a refusal, so it is asked before the blocks.
	if h, n := g.mazeHolds(st, r); h != nil && !st.excluded {
		g.mazeServe(&outbound{w, rc, g.Idle}, r, st, h, n)
		return
	}
	// Left out of the protection is not left open: who has to wait or sign in still has to.
	if !st.excluded && g.stopped(w, r, st) || g.waits(w, r, st) || g.signs(w, r, st) {
		return
	}

	// A connection that leaves HTTP cannot be inspected. Browsers do this for
	// WebSockets only, and an application that speaks HTTP/2 without encryption
	// would take the requests behind it from anybody.
	if up := r.Header.Get("Upgrade"); up != "" && !strings.EqualFold(up, "websocket") {
		r.Header.Del("Upgrade")
		r.Header.Del("Http2-Settings")
	}

	w = &outbound{w, rc, g.Idle}
	if st.excluded {
		if g.asksToSignIn(w, r, st) {
			return
		}
		if !g.Upstream.Allow() {
			w.Header().Set("Retry-After", "5")
			g.page(w, r, http.StatusServiceUnavailable, st.ref)
			return
		}
		g.proxy.ServeHTTP(w, r)
		return
	}
	if r.Body != nil && r.Body != http.NoBody {
		st.body = &inbound{ReadCloser: http.MaxBytesReader(w, r.Body, s.maxBody), rc: rc, idle: g.Idle}
		r.Body = st.body
	}
	prefix, truncated, err := peek(r, s.inspectN)
	if err != nil {
		var tooBig *http.MaxBytesError
		code := http.StatusBadRequest
		if errors.As(err, &tooBig) {
			code = http.StatusRequestEntityTooLarge
		} else if timedOut(err) {
			code = http.StatusRequestTimeout
		}
		g.page(w, r, code, st.ref)
		return
	}

	begin := time.Now()
	j := g.judge(r, st, prefix, truncated, st.exempt)
	st.visit, st.found = j.visit, j.signals
	if h := inspect.Identity(r.Header); peerTrusted && h != "" && !slices.ContainsFunc(s.app.ProxyHeaders, func(x string) bool { return strings.EqualFold(x, h) }) {
		g.Expose("identity header", "header "+h, "The proxy in front passes on "+h+", which says who the visitor is. If the proxy sets it, name it in app.proxy_headers. If not, a visitor can send it and be anybody: let the proxy remove it.")
	}
	took := time.Since(begin)
	if j.visit != nil && j.visit.Req != nil {
		j.visit.Req.Shrink()
	}
	g.Series.at(g.now()).inspect[g.Inspect.Observe(took)].Add(1)
	if why := g.mazeEntry(st, j, r); why != "" && g.mazeCatch(st, why) {
		// The request was judged, so the books are closed as for a refusal; the
		// incident says what gave the visitor away, and nobody is blocked.
		j.decision.Action, j.decision.Why, st.baited = decide.Observe, "caught in the maze: "+why, true
		h, n := g.mazeHolds(st, r)
		g.mazeServe(w, r, st, h, n)
		g.finish(st, j, true)
		return
	}
	d := j.decision
	refuse := false
	if g.challenge(w, r, st, j) {
		g.finish(st, j, false)
		return
	}
	if !(s.enforce && (d.Action == decide.Deny || d.Action == decide.Block)) && g.asksToSignIn(w, r, st) {
		g.finish(st, j, false)
		return
	}
	// Deferred, because the proxy panics when a visitor leaves in the middle of
	// a response, and an open request must always be closed in the books.
	defer func() { g.finish(st, j, refuse) }()
	g.outcome(d.Action)
	switch d.Action {
	case decide.Slow:
		if s.enforce {
			g.delay(r.Context(), d.Score)
		}
	case decide.Deny, decide.Block:
		// A probe for a secret file is let through once so the upstream can say
		// whether the file is really there. The answer is held back: a real file
		// is withheld and reported, a missing one becomes a decoy.
		if d.Action == decide.Deny && d.Method == "secret-file-probe" && r.Method == http.MethodGet {
			st.secret, st.hold = true, true
			break
		}
		refuse = s.enforce
	}
	st.hold = st.hold || d.Score >= decide.ObserveAt

	switch {
	case refuse:
		st.status = refusalCode(w.Header(), j.signals)
		dropCookies(w.Header(), r.Host, j.signals)
		g.page(w, r, st.status, st.ref)
	case !g.Upstream.Allow():
		st.status = http.StatusServiceUnavailable
		w.Header().Set("Retry-After", "5")
		g.page(w, r, st.status, st.ref)
	default:
		if truncated && !j.failed {
			g.watch(r, st, j, prefix)
		}
		st.sent = time.Now()
		g.proxy.ServeHTTP(w, r)
		if st.tee != nil {
			_ = rc.Flush() // the visitor does not wait for the checks in finish
		}
		if late := st.late.Load(); late != nil {
			j.signals, j.decision = late.signals, late.decision
			refuse = st.status == http.StatusForbidden && st.cut
			g.tally(&g.Count.Denied, Refused)
		}
	}
}

// stopped answers a visitor who is blocked.
func (g *Guard) stopped(w http.ResponseWriter, r *http.Request, st *state) bool {
	b := g.brain.Enforce.Check(st.who.Client, st.who.Session, g.brain.Track.AccountOf(st.who.Session))
	if b == nil && (!g.brain.Track.Established(st.who.Client) || g.brain.Enforce.Manual(st.who.Address)) {
		b = g.brain.Enforce.Check(st.who.Address)
	}
	if b == nil && g.Elsewhere != nil {
		if ip, err := netip.ParseAddr(st.ip); err == nil && !slices.ContainsFunc(st.set.allow, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			if until, yes := g.Elsewhere(ip); yes {
				b = &decide.BlockEntry{Until: until}
			}
		}
	}
	if b == nil || !st.set.enforce {
		return false
	}
	g.tally(&g.Count.Blocked, Blocked)
	w.Header().Set("Retry-After", fmt.Sprint(int(b.Until.Sub(g.now()).Seconds())+1))
	if b.Ref != "" {
		st.ref = b.Ref
	}
	g.page(w, r, http.StatusForbidden, st.ref)
	return true
}

var errLate = errors.New("attack in the rest of the body")

// watch inspects the rest of a large body while it streams. The application
// never receives the end of a request in which an attack is found, so it cannot
// act on it.
func (g *Guard) watch(r *http.Request, st *state, j judgement, prefix []byte) {
	tail := inspect.NewTail(j.visit.Req, prefix)
	if tail == nil {
		return
	}
	st.body.look = func(piece []byte, last bool) (err error) {
		if tail == nil {
			return nil
		}
		defer func() {
			if e := recover(); e != nil {
				g.Count.Failures.Add(1)
				slog.Error("inspection failed, request forwarded", "ref", st.ref, "error", fmt.Sprint(e))
				tail = nil
			}
		}()
		sigs := st.set.on.Keep(st.set.app.Except(j.visit.Req.Path, tail.Scan(piece, last)))
		if len(sigs) == 0 {
			return nil
		}
		sigs = append(sigs, j.signals...)
		d := decide.Fuse(sigs, j.pre.Risk, g.brain.Trust.At(j.pre.Route, j.pre.Trusted))
		if d.Score < decide.DenyAt {
			return nil
		}
		tail = nil // one is enough
		st.late.Store(&judgement{signals: sigs, decision: d})
		if st.set.enforce {
			return errLate
		}
		return nil
	}
}

// peek reads up to n bytes for inspection and puts them back in front of the
// rest, so large uploads still stream.
func peek(r *http.Request, n int) (prefix []byte, truncated bool, err error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, false, nil
	}
	var all bytes.Buffer
	if size := min(r.ContentLength, int64(n), 64<<10); size > 0 {
		all.Grow(int(size) + bytes.MinRead) // the visitor may send less than announced
	}
	if _, err := all.ReadFrom(io.LimitReader(r.Body, int64(n)+1)); err != nil {
		return nil, false, err
	}
	buf := all.Bytes()
	rest := r.Body
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(buf), rest), rest}
	if len(buf) > n {
		return buf[:n], true, nil
	}
	return buf, false, nil
}

const maxSleepers = 256

// delay makes probing expensive. The number of waiting requests is capped so
// that the brake cannot be used to exhaust the gateway itself.
func (g *Guard) delay(ctx context.Context, score float64) {
	if g.sleeping.Add(1) <= maxSleepers {
		g.sleep(ctx, time.Duration(400+2000*max(0, score-decide.SlowAt))*time.Millisecond)
	}
	g.sleeping.Add(-1)
}

// UseTransport replaces the connection to the upstream; the lab calls its demo
// site in process.
func (g *Guard) UseTransport(t http.RoundTripper) { g.proxy.Transport = t }

// NoSleep removes the delay for doubtful requests; the lab runs on simulated
// time.
func (g *Guard) NoSleep() { g.sleep = func(context.Context, time.Duration) {} }
