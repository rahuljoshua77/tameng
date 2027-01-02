// Package api is the way into the platform for people, programs and agents.
//
// All routes stand in one table together with who may use them. The table is
// also the source of the OpenAPI document and of the test that tries every
// route with every role, so a route without a decision about its rights cannot
// exist.
package api

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/ingest"
	"github.com/rahuljoshua77/tameng/internal/soc/intel"
	"github.com/rahuljoshua77/tameng/internal/soc/queue"
	"github.com/rahuljoshua77/tameng/internal/soc/respond"
	"github.com/rahuljoshua77/tameng/internal/soc/rules"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
	"github.com/rahuljoshua77/tameng/internal/soc/vuln"
)

// Role is what somebody may do. People have one of the first four, and each of
// them includes the ones before it.
type Role uint16

// The roles.
const (
	Viewer Role = 1 << iota
	Analyst
	Responder
	Admin
	Ingest   // may deliver events, nothing else
	Enforcer // may fetch the list of what is blocked, nothing else
	Agent    // an enrolled agent, only for its own things

	viewers    = Viewer | analysts
	analysts   = Analyst | responders
	responders = Responder | Admin
	everybody  = Role(0) // no login needed
)

var roleNames = map[string]Role{"viewer": Viewer, "analyst": Analyst, "responder": Responder, "admin": Admin, "ingest": Ingest, "enforcer": Enforcer, "gateway": Ingest | Enforcer, "agent": Agent}

// Health is the self-monitoring of the server.
type Health interface {
	// Problems lists what is wrong at the moment.
	Problems() []Problem
	// Describe returns the numbers for the page about the system.
	Describe(ctx context.Context) (any, error)
	// Settings that an administrator can change while the server runs.
	Settings(ctx context.Context) (Settings, error)
	Change(ctx context.Context, s Settings) error
	// Config shows the configuration file without secrets.
	Config() any
	// Backup writes a copy of the databases and returns its place.
	Backup(ctx context.Context) (string, error)
}

// Problem is something that limits the platform.
type Problem struct {
	ID    string    `json:"id"`
	Level string    `json:"level"` // warning or critical
	Text  string    `json:"text"`
	Since time.Time `json:"since"`
}

// Settings can be changed on the dashboard.
type Settings struct {
	EventDays      int  `json:"event_days"`
	IncidentDays   int  `json:"incident_days"`
	AuditDays      int  `json:"audit_days"`
	SilenceMinutes int  `json:"silence_minutes"` // for new sources, 0 = not watched
	Lookups        bool `json:"lookups"`         // may people ask reputation services
	AutoPaused     bool `json:"automatic_response_paused"`
}

// API holds what the routes need.
type API struct {
	Store   *store.Store
	Catalog *rules.Catalog
	Pipe    *ingest.Pipeline
	Intake  *ingest.Intake
	Queue   *queue.Queue
	Intel   *intel.Manager
	Respond *respond.Manager
	Vulns   *vuln.Manager
	Health  Health
	Version string

	Trusted []netip.Prefix // reverse proxies whose X-Forwarded-For counts
	Hosts   []string       // names under which the dashboard may be opened; empty = any
	Plain   bool           // without TLS, on the own machine or behind a proxy
	UI      http.Handler

	limits   limiter
	logins   limiter
	settings sync.Mutex    // reading and changing them belongs together
	dummy    func() string // makes a wrong name take as long as a wrong password
	hashing  chan struct{} // places for checking passwords
	reserved chan struct{} // the one for known addresses
	guesses  guesses
	failures failures
	codes    usedCodes
	hub      hub
	stats    []*routeStat
	closing  atomic.Bool
	beat     heartbeat
	replays  sync.Mutex // one at a time, because it reads a lot
	retries  sync.Mutex
	backups  sync.Mutex
}

type route struct {
	method, path string
	need         Role
	about        string
	in, out      any // examples for the documentation
	do           func(*call) (any, error)
	params       []string // name: meaning
}

// Who is on the other side.
type Who struct {
	Name   string
	Role   Role
	IP     string
	User   *store.User
	hash   string // of the session
	agent  *store.Agent
	cookie bool
}

type call struct {
	a   *API
	r   *http.Request
	w   http.ResponseWriter
	ctx context.Context
	who Who
}

// Error is an answer with a message for people.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Message }

func fail(status int, code, f string, a ...any) error {
	return &Error{status, code, fmt.Sprintf(f, a...)}
}

func invalid(f string, a ...any) error { return fail(422, "invalid", f, a...) }

const (
	maxBody    = 1 << 20
	maxBatch   = 32 << 20 // of events, after decompression
	cookieName = "tameng_session"
)

// raw is an answer that is not JSON.
type raw struct {
	kind, name string
	body       []byte
}

// Handler builds the server side of all routes.
func (a *API) Handler() http.Handler {
	a.limits.init(100, 300)
	a.logins.init(10.0/60, 10)
	a.dummy = sync.OnceValue(func() string { h, _ := HashPassword("nobody has this password"); return h })
	a.hashing, a.reserved = make(chan struct{}, 2), make(chan struct{}, 1)
	a.guesses.init()
	a.failures.init()
	a.hub.init()
	mux := http.NewServeMux()
	for _, rt := range a.routes() {
		st := &routeStat{method: rt.method, path: rt.path}
		a.stats = append(a.stats, st)
		mux.HandleFunc(rt.method+" /api/v1"+rt.path, func(w http.ResponseWriter, r *http.Request) { a.serve(w, r, rt, st) })
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		answer(w, &Error{404, "not_found", "there is no such route"})
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("GET /readyz", a.ready)
	mux.HandleFunc("GET /statusz", a.status)
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		c := &call{a: a, r: r, w: w, ctx: r.Context()}
		if err := c.identify(); err != nil || c.who.Role&(viewers|Enforcer) == 0 {
			answer(w, &Error{401, "login", "metrics need an API key with the role viewer or enforcer"})
			return
		}
		a.metrics(w, r)
	})
	mux.Handle("/", a.UI)
	return a.outer(mux)
}

// Close ends the streams, so that a shutdown does not wait for them.
func (a *API) Close() {
	if a.closing.CompareAndSwap(false, true) {
		a.hub.close()
	}
}

func (a *API) ready(w http.ResponseWriter, r *http.Request) {
	if a.closing.Load() || !a.alive(r.Context()) {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	fmt.Fprintln(w, "ready")
}

// heartbeat is the last answer of the database to /readyz.
type heartbeat struct {
	mu sync.Mutex
	at time.Time
	ok bool
}

// alive asks the database at most once a second. Everybody may call /readyz and
// /statusz, and a question is a write, so that a flood of probes must not become
// a flood of writes.
func (a *API) alive(ctx context.Context) bool {
	a.beat.mu.Lock()
	defer a.beat.mu.Unlock()
	if !a.beat.at.IsZero() && time.Since(a.beat.at) < time.Second {
		return a.beat.ok
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	a.beat.at, a.beat.ok = time.Now(), a.Store.Ping(ctx) == nil
	return a.beat.ok
}

// status is for monitoring from outside. Unlike /readyz it also fails when the
// server answers, but detection does not work. It does not say why, because
// everybody can ask.
func (a *API) status(w http.ResponseWriter, r *http.Request) {
	for _, p := range a.Health.Problems() {
		if p.Level == "critical" {
			http.Error(w, "critical", http.StatusServiceUnavailable)
			return
		}
	}
	a.ready(w, r)
}

func (a *API) outer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		if a.secure(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if !a.knownHost(r.Host) { // DNS rebinding
			http.Error(w, "unknown host name", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *API) knownHost(hostport string) bool {
	if len(a.Hosts) == 0 {
		return true
	}
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		h = strings.Trim(hostport, "[]")
	}
	if ip, err := netip.ParseAddr(h); err == nil || h == "localhost" {
		// An address cannot be pointed somewhere else by a name server.
		return h == "localhost" || ip.IsValid()
	}
	for _, x := range a.Hosts {
		if strings.EqualFold(x, h) {
			return true
		}
	}
	return false
}

// secure says whether the browser speaks TLS with us, or with the proxy.
func (a *API) secure(r *http.Request) bool {
	return r.TLS != nil || a.proxied(r) && r.Header.Get("X-Forwarded-Proto") == "https"
}

func (a *API) proxied(r *http.Request) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && within(a.Trusted, ap.Addr())
}

func within(l []netip.Prefix, ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	for _, p := range l {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// client finds the address of the other side. A header counts only when a
// configured proxy has written it.
func (a *API) client(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	ip := ap.Addr().Unmap().WithZone("")
	if within(a.Trusted, ip) {
		hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		for i := len(hops) - 1; i >= 0; i-- {
			h, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil {
				break
			}
			if ip = h.Unmap().WithZone(""); !within(a.Trusted, ip) {
				break
			}
		}
	}
	return ip.String()
}

func (a *API) serve(w http.ResponseWriter, r *http.Request, rt route, st *routeStat) {
	began := time.Now()
	status := 500
	defer func() {
		if p := recover(); p != nil {
			slog.Error("a request failed", "route", rt.method+" "+rt.path, "panic", p, "stack", string(debug.Stack()))
			answer(w, errors.New("panic"))
		}
		st.done(status, time.Since(began))
	}()
	w.Header().Set("Cache-Control", "no-store")
	c := &call{a: a, r: r, w: w, ctx: r.Context()}
	v, err := c.run(rt)
	if err != nil {
		status = answer(w, err)
		if status >= 500 {
			slog.Error("a request failed", "route", rt.method+" "+rt.path, "error", err)
		}
		return
	}
	status = 200
	switch v := v.(type) {
	case raw:
		w.Header().Set("Content-Type", v.kind)
		if v.name != "" {
			w.Header().Set("Content-Disposition", `attachment; filename="`+v.name+`"`)
		}
		_, _ = w.Write(v.body)
	case streamed:
	case nil:
		status = 204
		w.WriteHeader(204)
	default:
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if err := json.NewEncoder(w).Encode(v); err != nil && r.Context().Err() == nil {
			slog.Error("an answer could not be written", "route", rt.path, "error", err)
		}
	}
}

// streamed says that the route has written its answer itself.
type streamed struct{}

func (c *call) run(rt route) (any, error) {
	if c.who.IP = c.a.client(c.r); rt.need != everybody {
		if err := c.identify(); err != nil {
			return nil, err
		}
		if c.who.Role&rt.need == 0 {
			return nil, fail(403, "forbidden", "your role does not allow this")
		}
		if c.who.User != nil && c.who.User.MustChange && rt.path != "/me" && rt.path != "/me/password" && rt.path != "/logout" {
			return nil, fail(403, "password", "choose a new password first")
		}
	}
	key := c.who.Name
	if key == "" {
		key = c.who.IP
	}
	if c.who.Role&(Ingest|Agent) == 0 && !c.a.limits.allow(key, time.Now()) {
		c.w.Header().Set("Retry-After", "5")
		return nil, fail(429, "too_many_requests", "too many requests, wait a few seconds")
	}
	if rt.path != "/ingest" && rt.path != "/agent/events" && rt.path != "/agent/vulnerabilities" { // these have a limit of their own
		c.r.Body = http.MaxBytesReader(c.w, c.r.Body, maxBody)
	}
	for name, l := range c.r.URL.Query() {
		for _, v := range l {
			if len(v) > maxQuery {
				return nil, invalid("%s is longer than %d characters", event.Clip(name, 60), maxQuery)
			}
		}
	}
	if !rt.looks() {
		// What was begun is finished, also when the other side does not wait for
		// it: a change without its entry in the audit log, or a rule that is on in
		// the database and off in the engine, is worse than an answer that nobody
		// reads.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(c.ctx), longest)
		defer cancel()
		c.ctx = ctx
	}
	return rt.do(c)
}

const (
	maxQuery = 2000
	longest  = 30 * time.Minute // for a change; a backup of a large server takes minutes
)

// looks says whether a route changes nothing. Some of those need a body and are
// a POST for that reason only.
func (rt route) looks() bool {
	switch rt.path {
	case "/rules/check", "/rules/replay", "/decoders/try":
		return true
	}
	return rt.method == http.MethodGet
}

// identify finds out who is asking.
func (c *call) identify() error {
	login := fail(401, "login", "log in first")
	if t, ok := strings.CutPrefix(c.r.Header.Get("Authorization"), "Bearer "); ok {
		if strings.HasPrefix(t, "tma_") {
			ag, err := c.a.Store.AgentByHash(c.ctx, store.Hash(t))
			if errors.Is(err, store.ErrNotFound) {
				return fail(401, "agent", "the agent is not known or was disabled")
			} else if err != nil {
				return err
			}
			c.who.Name, c.who.Role, c.who.agent = "agent:"+ag.Name, Agent, &ag
			return nil
		}
		k, err := c.a.Store.KeyByHash(c.ctx, store.Hash(t))
		if errors.Is(err, store.ErrNotFound) {
			return fail(401, "key", "the API key is not valid")
		} else if err != nil {
			return err
		}
		c.who.Name, c.who.Role = "key:"+k.Name, roleNames[k.Role]
		return nil
	}
	ck, err := c.r.Cookie(cookieName)
	if err != nil {
		return login
	}
	_, u, err := c.a.Store.Session(c.ctx, store.Hash(ck.Value), sessionIdle)
	if errors.Is(err, store.ErrNotFound) {
		return login
	} else if err != nil {
		return err
	}
	// A browser sends the cookie also when another site has caused the request.
	// Other sites cannot add this header, and cannot fake where they are from.
	if c.r.Method != http.MethodGet {
		if c.r.Header.Get("X-Tameng") == "" || !sameSite(c.r) {
			return fail(403, "csrf", "the request did not come from the dashboard")
		}
	}
	c.who.Name, c.who.Role, c.who.User, c.who.hash, c.who.cookie = u.Name, roleNames[u.Role], &u, store.Hash(ck.Value), true
	return nil
}

func sameSite(r *http.Request) bool {
	if s := r.Header.Get("Sec-Fetch-Site"); s != "" && s != "same-origin" {
		return false
	}
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	return err == nil && strings.EqualFold(u.Host, r.Host)
}

// answer writes an error and returns its status.
func answer(w http.ResponseWriter, err error) int {
	e := &Error{500, "internal", "something went wrong inside of Tameng; the log of the server says more"}
	var (
		own      *Error
		conflict *store.Conflict
		bad      *rules.Invalid
		refused  *respond.Refused
		tooLarge *http.MaxBytesError
	)
	switch {
	case errors.As(err, &own):
		e = own
	case errors.As(err, &conflict):
		e = &Error{409, "conflict", conflict.Message}
	case errors.As(err, &bad):
		e = &Error{422, "invalid", bad.Message}
	case errors.As(err, &refused):
		e = &Error{422, "refused", refused.Reason}
	case errors.As(err, &tooLarge):
		e = &Error{413, "too_large", "the request is too large"}
	case errors.Is(err, store.ErrNotFound):
		e = &Error{404, "not_found", "this does not exist (any more)"}
	case errors.Is(err, store.ErrExists):
		e = &Error{409, "exists", "this measure exists already"}
	case errors.Is(err, queue.ErrFull):
		w.Header().Set("Retry-After", "10")
		e = &Error{429, "queue_full", "the queue is full, send this again later"}
	case errors.Is(err, context.DeadlineExceeded):
		e = &Error{503, "slow", "this took too long; choose a shorter time or a narrower filter"}
	case errors.Is(err, context.Canceled):
		e = &Error{499, "canceled", "the request was canceled"}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": e.Code, "message": e.Message}})
	return e.Status
}

// read takes the JSON body of a request. Unknown names are mistakes.
func read[T any](c *call) (v T, err error) {
	d := json.NewDecoder(c.r.Body)
	d.DisallowUnknownFields()
	if err = d.Decode(&v); err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			return v, err
		}
		return v, fail(400, "json", "the body is not valid: %v", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return v, fail(400, "json", "there is something behind the end of the body")
	}
	return v, nil
}

// on reads a switch. A missing value is a mistake and does not mean off.
func (c *call) on() (bool, error) {
	in, err := read[onIn](c)
	if err == nil && in.On == nil {
		err = invalid("say on: true or on: false")
	}
	if err != nil {
		return false, err
	}
	return *in.On, nil
}

func (c *call) id() (int64, error) {
	n, err := strconv.ParseInt(c.r.PathValue("id"), 10, 64)
	if err != nil || n <= 0 {
		return 0, store.ErrNotFound
	}
	return n, nil
}

func (c *call) q(name string) string { return c.r.URL.Query().Get(name) }

func (c *call) num(name string, otherwise int) int {
	if n, err := strconv.Atoi(c.q(name)); err == nil {
		return n
	}
	return otherwise
}

// oneOf checks a parameter with a few possible values.
func (c *call) oneOf(name string, values ...string) error {
	if v := c.q(name); v != "" && !slices.Contains(values, v) {
		return invalid("%s is one of: %s", name, strings.Join(values, ", "))
	}
	return nil
}

// number reads the number of something from a parameter, 0 without one.
func (c *call) number(name string) (int64, error) {
	v := c.q(name)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 1 {
		return 0, invalid("%s is not a number", name)
	}
	return n, nil
}

func (c *call) page() store.Page {
	return store.Page{Limit: c.num("limit", 50), Offset: c.num("offset", 0)}
}

// span reads from and to, or a range such as 24h that ends now.
func (c *call) span(otherwise time.Duration) (from, to time.Time, err error) {
	now := time.Now().UTC()
	get := func(name string) (time.Time, error) {
		v := c.q(name)
		if v == "" {
			return time.Time{}, nil
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return t, invalid("%s is not a time such as 2026-01-31T08:00:00Z", name)
		}
		return t.UTC(), nil
	}
	if from, err = get("from"); err != nil {
		return
	}
	if to, err = get("to"); err != nil {
		return
	}
	if to.IsZero() {
		to = now
	}
	if from.IsZero() {
		d := otherwise
		if v := c.q("range"); v != "" {
			if days, ok := strings.CutSuffix(v, "d"); ok {
				n, e := strconv.Atoi(days)
				if e != nil || n < 1 || n > 400 {
					return from, to, invalid("the range is not valid")
				}
				d = time.Duration(n) * 24 * time.Hour
			} else if d, err = time.ParseDuration(v); err != nil || d <= 0 || d > 400*24*time.Hour {
				return from, to, invalid("the range is not valid")
			}
		}
		from = to.Add(-d)
	}
	if !from.Before(to) {
		return from, to, invalid("the beginning is not before the end")
	}
	if to.Sub(from) > maxSpan {
		return from, to, invalid("the time is longer than ten years")
	}
	return from, to, nil
}

const maxSpan = 3653 * 24 * time.Hour // nothing is kept for longer

// List is a part of a longer list.
type List[T any] struct {
	Items []T `json:"items"`
	Total int `json:"total"`
}

func list[T any](l []T, n int, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	if l == nil {
		l = []T{}
	}
	return List[T]{l, n}, nil
}

func all[T any](l []T, err error) (any, error) { return list(l, len(l), err) }

// entry says who changes something. It is handed to the change and stored in the
// same transaction. Written afterwards, the entries of two people who change the
// same at once could change places, and the last one would name what does not
// hold.
func (c *call) entry(action, object, detail string) store.Entry {
	return store.Entry{Actor: c.who.Name, IP: c.who.IP, Action: action, Object: object, Detail: event.Clip(detail, 2000)}
}

// audit writes down what somebody has done when that is not a change which a
// later one can replace: a login, an export, a backup. For the settings a lock
// keeps the order. When it is not possible the request fails, so that somebody
// notices.
func (c *call) audit(action, object, detail string) error {
	return c.a.Store.Audit(c.ctx, c.entry(action, object, detail))
}

// failures limits how many failed logins are written down, because the audit log
// must not grow as fast as somebody can send requests. What is left out is
// counted in the next entry.
type failures struct {
	limit limiter
	mu    sync.Mutex
	more  int
}

func (f *failures) init() { f.limit.init(.5, 60) }

func (c *call) auditFailure(why string) error {
	f := &c.a.failures
	f.mu.Lock()
	if !f.limit.allow("", time.Now()) {
		f.more++
		f.mu.Unlock()
		return nil
	}
	more := f.more
	f.more = 0
	f.mu.Unlock()
	if more > 0 {
		why += fmt.Sprintf("; %d more failed logins before this one were not written down", more)
	}
	return c.audit("login.failed", "", why)
}

// body opens the body of a delivery, also a compressed one, with a limit that a
// compressed bomb cannot get around.
func (c *call) body() (io.Reader, error) {
	rc := http.NewResponseController(c.w)
	_ = rc.SetReadDeadline(time.Now().Add(2 * time.Minute)) // not every server can; its own limit stays then
	var r io.Reader = http.MaxBytesReader(c.w, c.r.Body, maxBatch)
	if strings.EqualFold(c.r.Header.Get("Content-Encoding"), "gzip") {
		z, err := gzip.NewReader(r)
		if err != nil {
			return nil, fail(400, "gzip", "the body is not compressed with gzip")
		}
		r = z
	}
	return &capped{r, maxBatch}, nil
}

type capped struct {
	r    io.Reader
	left int64
}

func (l *capped) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, &http.MaxBytesError{Limit: maxBatch}
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}

// TLSConfig is what the server accepts.
func TLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
}
