package guard

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/maze"
)

// The maze is what an automated attacker gets instead of a refusal. A refusal
// tells it to change its approach; the maze tells it that it is getting
// somewhere. The rules of package maze say who enters. Every path exists, every list has a next page, every object has
// owners, children and a hidden neighbour, and the usual holes answer the usual
// tests. Nothing in it is read from the application or from a database: the
// pages are made from a keyed hash of the address, so the same address always
// gets the same page, which is what an attacker that checks its own findings
// twice needs to see.
//
// The data is invented and looks it: addresses end in example.com, numbers in
// 0800-0000, identity numbers begin with 0000. Every credential in it is a
// decoy credential of this visitor, so using one is proof, see canary.

const (
	maxHeld         = 10_000 // visitors in the maze at once; past it nobody new is let in
	maxMazeSleepers = 256    // answers that wait at the same time, so the delay cannot starve the gateway
	maxHeldAddress  = 50     // of them from one address, or one attacker with many names would fill it

	// What a visitor changes is remembered, within limits: it is the visitor who
	// decides how much is written.
	maxEdits     = 16     // records of one visitor
	maxAllEdits  = 20_000 // records of all visitors
	maxEditField = 16     // fields of one record
	maxEditValue = 100    // bytes of one value
)

type mazeState struct {
	mu    sync.Mutex
	held  map[string]*held
	from  map[string]int // address -> visitors in the maze
	edits int            // records that are remembered for all of them
	swept time.Time      // when those who had left were last let out
	slow  atomic.Int64
}

// drop lets a visitor out. The caller holds the lock.
func (m *mazeState) drop(client string) {
	h := m.held[client]
	if h == nil {
		return
	}
	delete(m.held, client)
	m.edits -= len(h.edits)
	if m.from[h.address]--; m.from[h.address] <= 0 {
		delete(m.from, h.address)
	}
}

// held is one visitor in the maze.
type held struct {
	address     string
	since, last time.Time
	n           int
	why         string
	edits       map[string]map[string]any // by path: what the visitor changed
}

// gradual are the methods that take many requests to show. No single link can
// make a visitor look like that.
var gradual = map[string]bool{"content-discovery": true, "param-mining": true, "payload-probing": true}

// mazeEntry says why this request puts its sender in the maze, or "" when it
// does not. The rules of the configuration say who qualifies. What protects
// customers stands here, and no rule can change it: whoever is known, trusted,
// let in by the operator, a search engine or a declared assessment never enters,
// and neither does somebody with a session or behind an address that regular
// users share.
//
// Others can make the browser of a customer send a request, with a page of their
// own or with a link. So a request that comes from another site never counts, and
// one that opens an address counts only for what takes many requests.
func (g *Guard) mazeEntry(st *state, j judgement, r *http.Request) string {
	m, plan := st.set.maze, st.set.plan
	if !m.Enabled || plan == nil || st.exempt || st.hearsay || st.crawler > 0 || j.failed || j.pre.Trusted || j.elsewhere || g.spared(m, r) {
		return ""
	}
	d := j.decision
	refused, detected := d.Action == decide.Deny || d.Action == decide.Block, ""
	if d.Action != decide.Allow {
		detected = d.Method
	}
	honeytoken, decoyPath := st.decoy != "", st.set.traps[st.path]
	var signals, content []string
	for _, s := range j.signals {
		if s.Confidence < decide.ObserveAt {
			continue
		}
		signals = append(signals, s.Rule)
		if s.Family == core.FamSignature && !slices.Contains(content, s.Method) {
			content = append(content, s.Method)
		}
	}
	// Most requests are clean, and from a visitor of which nothing is known. They
	// end here.
	if detected == "" && len(signals) == 0 && !honeytoken && !decoyPath && !plan.rules.Names(st.path) && !g.intel.knows(st.who.Client) {
		return ""
	}
	sighting := sighted(r, st, g.now())
	sighting.Detected, sighting.Content, sighting.Refused, sighting.Honeytoken, sighting.DecoyPath = detected, content, refused, honeytoken, decoyPath
	seen, threat := g.intel.sight(st.who.Client, st.who.Address, program(r.UserAgent()), sighting)
	if honeytoken {
		g.mazeTokenUsed(st, st.decoy, st.path)
	}
	hit, watched := plan.rules.Ask(maze.Facts{Path: st.path, Method: r.Method, Agent: r.UserAgent(), Detected: detected, Signals: signals,
		Honeytoken: honeytoken, DecoyPath: decoyPath, Refused: refused, RequestScore: d.Score, Score: threat.Score, Threshold: plan.threshold,
		Confidence: threat.Confidence, Requests: seen.Suspicious})
	note := func(h maze.Hit, outcome string) {
		g.intel.fitted(MazeHit{At: g.now(), Ref: st.ref, Client: st.who.Client, Rule: h.Rule.ID, Action: h.Rule.Action, Outcome: outcome,
			Path: st.path, Score: threat.Score, Reasons: h.Reasons})
	}
	for _, w := range watched {
		note(w, "noted")
	}
	if hit == nil {
		return ""
	}
	if hit.Rule.Action == maze.Spare {
		note(*hit, "spared")
		return ""
	}
	// Asked last: most requests give no reason, and asking costs hashing and locks.
	kept := ""
	switch opened := r.Header.Get("Sec-Fetch-Mode") == "navigate"; {
	case opened && !(refused && gradual[detected]):
		kept = "not caught: a browser only opened an address"
	case g.intel.sparedNow(st.who.Client, g.now()):
		kept = "not caught: let out by the operator"
	case g.customer(st, r):
		kept = "not caught: the request has a session"
	case g.brain.Track.Shared(st.who.Address):
		kept = "not caught: regular users share the address"
	case !st.set.enforce:
		kept = "would be caught, but Tameng only observes"
	}
	if kept != "" {
		note(*hit, kept)
		return ""
	}
	note(*hit, "caught")
	st.rule, st.profile = hit.Rule.ID, cmp.Or(hit.Rule.Profile, m.Profile)
	return mazeReason(hit.Rule, detected)
}

// mazeReason says in words why a rule led somebody in.
func mazeReason(r maze.Rule, detected string) string {
	why := "a rule fitted"
	switch when := r.When; {
	case when.Honeytoken:
		why = "used a decoy credential"
	case when.DecoyPath:
		why = "opened an address that exists only to be found"
	case when.Refused && len(when.Detected) > 0:
		why = "refused for the way of a program (" + detected + ")"
	case when.OverThreshold:
		why = "refused, with a threat score over the threshold"
	}
	return why + ", rule " + r.ID
}

var assetTypes = set(".js .css .png .jpg .jpeg .gif .svg .ico .woff .woff2 .ttf .webp .map")

// sighted is what any request says about its sender, whatever is in it.
func sighted(r *http.Request, st *state, now time.Time) maze.Sighting {
	from, err := url.Parse(r.Referer())
	path := inspect.CanonicalPath(r.URL.EscapedPath())
	return maze.Sighting{At: now, Steered: st.robot, Asset: assetTypes[path[max(0, strings.LastIndexByte(path, '.')):]],
		Referred: err == nil && from.Host != "" && from.Host == r.Host, Browser: r.Header.Get("Sec-Fetch-Mode") != ""}
}

// handedFor tells for which service a decoy credential of the maze was given out.
func (g *Guard) handedFor(head string) string {
	if h, ok := g.brain.HandedTo(head); ok {
		if service, ok := strings.CutPrefix(h.Path, "maze:"); ok {
			return service
		}
	}
	return ""
}

// mazeTokenUsed notes the use of a decoy credential, and whom it was given to.
func (g *Guard) mazeTokenUsed(st *state, head, path string) {
	owner, service := "", "general"
	if h, ok := g.brain.HandedTo(head); ok {
		owner = h.Client
		if s, ok := strings.CutPrefix(h.Path, "maze:"); ok {
			service = s
		} else if strings.HasPrefix(h.Path, "/") {
			service = "a file of the site"
		}
	}
	g.intel.used(st.who.Client, st.who.Address, owner, head, service, path, g.now())
}

// customer tells whether a request may carry the session of a real person. The
// credentials that the maze itself hands out do not count, and neither does a
// token that says it is not signed.
func (g *Guard) customer(st *state, r *http.Request) bool {
	if st.who.Session == "" || !st.token {
		return st.who.Session != ""
	}
	a := r.Header.Get("Authorization")
	if g.usesCanary(&http.Request{Header: http.Header{"Authorization": {a}}, URL: &url.URL{}}, nil) {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(a, "Bearer "), ".")
	if len(parts) != 3 {
		return true
	}
	head, _ := base64.RawURLEncoding.DecodeString(parts[0])
	return parts[2] != g.mazeSignature(st.who.Client) && !reUnsigned.Match(head)
}

var reUnsigned = regexp.MustCompile(`(?i)"alg"\s*:\s*"none"`)

// mazeSignature is the end of the token that the login of the maze gives out.
func (g *Guard) mazeSignature(client string) string {
	return base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, "%016x", g.mazeRand("jwt", client).Uint64()))
}

func (g *Guard) spared(m config.Maze, r *http.Request) bool {
	ua := strings.ToLower(r.UserAgent())
	return slices.ContainsFunc(m.SpareAgents, func(p string) bool { return strings.HasPrefix(ua, strings.ToLower(p)) })
}

// mazeHolds renews and returns the record of a visitor that is in the maze.
func (g *Guard) mazeHolds(st *state, r *http.Request) (h *held, n int) {
	m := st.set.maze
	if !m.Enabled || !st.set.enforce || st.exempt || st.hearsay {
		return nil, 0
	}
	g.maze.mu.Lock()
	caught := g.maze.held[st.who.Client] != nil
	g.maze.mu.Unlock()
	if !caught || g.customer(st, r) {
		return nil, 0 // with a session it may be a customer who shares the address and the browser
	}
	g.maze.mu.Lock()
	defer g.maze.mu.Unlock()
	if h = g.maze.held[st.who.Client]; h == nil {
		return nil, 0
	}
	now := g.now()
	if now.Sub(h.last) > time.Duration(m.HoldMinutes)*time.Minute {
		g.maze.drop(st.who.Client)
		return nil, 0
	}
	h.last = now
	h.n++
	return h, h.n
}

// mazeCatch puts a visitor in the maze. It fails when the maze is full.
func (g *Guard) mazeCatch(st *state, why string) bool {
	entered, inside := g.mazeKeep(st, why)
	if entered {
		g.intel.caught(st.who.Client, st.who.Address, st.rule, why, st.profile, g.now())
	}
	if !inside {
		g.intel.note(MazeEvent{At: g.now(), Kind: "maze full", Client: st.who.Client})
	}
	return inside
}

// mazeKeep makes the record of a visitor that is in the maze. entered says that
// it was not there before.
func (g *Guard) mazeKeep(st *state, why string) (entered, inside bool) {
	now, ttl := g.now(), time.Duration(st.set.maze.HoldMinutes)*time.Minute
	g.maze.mu.Lock()
	defer g.maze.mu.Unlock()
	if g.maze.held == nil {
		g.maze.held, g.maze.from = map[string]*held{}, map[string]int{}
	}
	// Who never comes back would keep the room of the address and the remembered
	// records until the whole maze is full. Once a second is often enough.
	if now.Sub(g.maze.swept) >= time.Second {
		g.maze.swept = now
		for k, h := range g.maze.held {
			if now.Sub(h.last) > ttl {
				g.maze.drop(k)
			}
		}
	}
	// Requests sent at once all reach this place. Counting each would fill the
	// room of the address for good, because a visitor leaves only once.
	if h := g.maze.held[st.who.Client]; h != nil {
		if now.Sub(h.last) <= ttl {
			h.last = now // the caller looks it up again and must find it
			return false, true
		}
		g.maze.drop(st.who.Client)
	}
	if g.maze.from[st.who.Address] >= maxHeldAddress || len(g.maze.held) >= maxHeld {
		return false, false
	}
	g.maze.held[st.who.Client] = &held{address: st.who.Address, since: now, last: now, why: why}
	g.maze.from[st.who.Address]++
	g.Count.Trapped.Add(1)
	g.brain.Hand(g.canary(st.who.Client)[:16], brain.Handed{Client: st.who.Client, Address: st.who.Address, At: now, Path: "(maze)"})
	g.log.Add(journal.Entry{Event: "system", Client: st.who.Client, Ref: st.ref, Note: "caught in the maze: " + why})
	return true, true
}

// mazeRelease lets out a visitor that was taken for an attacker by mistake.
func (g *Guard) mazeRelease(client string) {
	g.maze.mu.Lock()
	g.maze.drop(client)
	g.maze.mu.Unlock()
	g.intel.forget(client, "its incident was marked as not an attack", false, g.now())
}

// mazeWait makes the visitor wait. The number of waiting answers is capped.
func (g *Guard) mazeWait(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	if g.maze.slow.Add(1) <= maxMazeSleepers {
		g.sleep(ctx, d)
	}
	g.maze.slow.Add(-1)
}

// mazeServe answers one request of a visitor that is in the maze.
func (g *Guard) mazeServe(w http.ResponseWriter, r *http.Request, st *state, h *held, n int) {
	// A fault in a page of the maze must never become a request to the application.
	defer func() {
		if e := recover(); e != nil {
			g.Count.Failures.Add(1)
			slog.Error("a page of the maze could not be made", "ref", st.ref, "error", fmt.Sprint(e))
			st.status = http.StatusServiceUnavailable
			w.WriteHeader(st.status)
		}
	}()
	cfg, now := st.set.maze, g.now()
	client, address := st.who.Client, st.who.Address
	// Every page costs something to make, so no visitor may ask without end.
	if wait, ok := g.intel.spend(client, address, now, cmp.Or(cfg.PerSecond, 30)); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		w.Header().Set("Cache-Control", "no-store")
		st.status = http.StatusTooManyRequests
		w.WriteHeader(st.status)
		return
	}
	var body []byte
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		body, _ = io.ReadAll(io.LimitReader(r.Body, 8<<10))
	}
	proto := r.Header.Get("X-Forwarded-Proto")
	if proto != "https" {
		proto = "http"
		if r.TLS != nil {
			proto = "https"
		}
	}
	in := mazeIn{method: r.Method, path: inspect.CanonicalPath(r.URL.EscapedPath()), raw: r.URL.EscapedPath(), header: r.Header, body: body,
		site: proto + "://" + r.Host, client: client, html: strings.Contains(r.Header.Get("Accept"), "text/html"),
		world: newMazeWorld(cfg, g.intel.profileOf(client)), opens: g.handedFor}
	if len(r.URL.RawQuery) <= 4096 {
		in.query = r.URL.Query()
	}
	g.maze.mu.Lock()
	in.edits = h.edits[in.path]
	g.maze.mu.Unlock()

	out := g.mazeBuild(in, time.Duration(cfg.MaxDelaySec)*time.Second)
	if out.edit != nil {
		g.maze.mu.Lock()
		if h.edits == nil {
			h.edits = map[string]map[string]any{}
		}
		if _, known := h.edits[in.path]; known {
			h.edits[in.path] = out.edit
		} else if g.maze.held[client] == h && len(in.path) <= 256 && len(h.edits) < maxEdits && g.maze.edits < maxAllEdits {
			h.edits[in.path] = out.edit
			g.maze.edits++
		}
		g.maze.mu.Unlock()
	}
	// The credentials that this page shows are remembered, so that whoever uses
	// one later is tied to the visitor who read it.
	served := out.served
	if own := g.canary(client); bytes.Contains(out.body, []byte(own)) {
		if served == nil {
			served = map[string]string{}
		}
		served[own[:16]] = "general"
	}
	for head, service := range served {
		if g.intel.given(client, address, head, service, in.path, now) && service != "general" {
			g.brain.Hand(head, brain.Handed{Client: client, Address: address, At: now, Path: "maze:" + service})
		}
	}
	if heads := g.canaries(r, body); len(heads) > 0 {
		g.mazeProof(st, in.path, heads[0])
		for _, head := range heads {
			g.mazeTokenUsed(st, head, in.path)
		}
	}
	if n > 1 { // the request that led in was weighed already
		sighting := sighted(r, st, now)
		sighting.Content = out.tried
		g.intel.sight(client, address, program(r.UserAgent()), sighting)
	}
	step := MazeStep{At: now, Method: r.Method, Path: in.path, Status: out.status, Service: out.service, Depth: out.depth, Tried: out.tried}
	post, tarpit := g.intel.answered(client, address, step, in.path, out.leads, in.world, cfg.Adaptive)
	if post != "" {
		out = mazePost(out, post)
	}
	base := time.Duration(cfg.DelayMS) * time.Millisecond
	g.mazeWait(r.Context(), base+out.delay+tarpit)

	hd := w.Header()
	hd.Set("Content-Type", out.ctype)
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	// The maze repeats what it is sent, on the address of the real site. If a
	// customer ever ends up here, nothing in the page may run with their session.
	hd.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	hd.Set("Referrer-Policy", "no-referrer")
	if out.status == http.StatusForbidden && strings.HasPrefix(in.path, "/admin") {
		hd.Set("WWW-Authenticate", `Bearer realm="admin"`)
	}
	st.status = out.status
	w.WriteHeader(out.status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(out.body)
	}
	g.Count.Mazed.Add(1)
	switch n {
	case 10, 100, 1000, 10000:
		g.log.Add(journal.Entry{Event: "system", Client: client, Note: fmt.Sprintf("still in the maze: %d requests in %s", n, g.now().Sub(h.since).Round(time.Second))})
	}
}

// mazePost puts a lead on a page that the visitor has not read before.
func mazePost(out mazeOut, href string) mazeOut {
	switch {
	case strings.HasPrefix(out.ctype, "text/html"):
		a := html.EscapeString(href)
		out.body = bytes.Replace(out.body, []byte("</body>"), []byte(`<p>Notice: this has moved to <a href="`+a+`">`+a+`</a></p></body>`), 1)
	case strings.HasPrefix(out.ctype, "application/json") && bytes.HasPrefix(out.body, []byte("{\n")):
		quoted, _ := json.Marshal(href)
		out.body = append([]byte("{\n  \"_notice\": {\"message\": \"this has moved\", \"href\": "+string(quoted)+"},\n"), out.body[2:]...)
	case strings.HasPrefix(out.ctype, "text/plain"):
		out.body = append(slices.Clip(out.body), "# moved to "+href+"\n"...)
	}
	return out
}

// canaries returns the decoy credentials of this gateway that a request carries,
// each by the part that tells where it came from.
func (g *Guard) canaries(r *http.Request, body []byte) (heads []string) {
	find := func(s string) {
		if !longHex(s) {
			return
		}
		for _, at := range reHex32.FindAllStringSubmatch(strings.ToLower(s), 4) {
			if m := at[1]; len(heads) < 4 && !slices.Contains(heads, m[:16]) && strings.TrimPrefix(g.priv.Pseudonym("m", m[:16]), "m_") == m[16:] {
				heads = append(heads, m[:16])
			}
		}
	}
	find(r.URL.RawQuery)
	find(string(body))
	for _, name := range []string{"Authorization", "Cookie", "X-Api-Key", "X-Auth-Token", "X-Vault-Token", "Private-Token", "X-Access-Token"} {
		v := r.Header.Get(name)
		if enc, ok := strings.CutPrefix(v, "Basic "); ok {
			if raw, err := base64.StdEncoding.DecodeString(enc); err == nil {
				v = string(raw)
			}
		}
		find(v)
	}
	return heads
}

// usesCanary tells whether a request carries a decoy credential of this gateway.
func (g *Guard) usesCanary(r *http.Request, body []byte) bool { return len(g.canaries(r, body)) > 0 }

// mazeProof files the use of a decoy credential inside the maze as an incident.
// The visitor is not told, and stays where it is.
func (g *Guard) mazeProof(st *state, path, head string) {
	sig := core.Signal{Rule: "decoy.canary", Method: "canary-use", Family: core.FamDecoy, Confidence: .99, Decisive: true, Where: "path:" + path,
		Evidence: "a decoy credential from the maze was used inside the maze"}
	d := decide.Decision{Action: decide.Observe, Score: .99, Method: "canary-use", Families: []core.Family{core.FamDecoy}, Why: "decoy credential used; the visitor stays in the maze"}
	g.brain.Record(brain.Report{Ref: st.ref, Who: st.who, Route: "MAZE " + path, Status: http.StatusOK, Signals: []core.Signal{sig}, Decision: d,
		Baited: true, Decoy: head})
}

// ---------------------------------------------------------------------------
// The pages. Everything below is a function of the request and of the secret.

type mazeIn struct {
	method, path, raw string
	query             url.Values
	header            http.Header
	body              []byte
	site, client      string
	html              bool
	edits             map[string]any
	world             mazeWorld
	opens             func(head string) string // the service a credential was given for; nil knows none
}

type mazeOut struct {
	status int
	ctype  string
	body   []byte
	delay  time.Duration  // a hole that makes the program wait as long as it asks
	edit   map[string]any // what a write changed, to be remembered

	service string            // which part of the maze answered
	depth   int               // and how far along the trail
	leads   []string          // the pages that the answer points at as the next step
	served  map[string]string // credentials that it shows: head -> service
	tried   []string          // attack methods that the request shows
}

var mazeResources = strings.Fields("users accounts orders invoices payments tickets vouchers reports exports webhooks tokens sessions settings audit-log roles teams projects files notifications subscriptions refunds partners campaigns devices")

var mazeWords = strings.Fields("admin api backup beta billing cache cdn config console dashboard data debug dev docs download export files forms graphql health help import internal invoices jobs logs mail manage media metrics monitor old panel partner payment portal private profile public reports reset search secure settings staging status support test tmp upload users webhook")

var (
	reNumeric = regexp.MustCompile(`^\d{1,9}$`)
	reSafe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	reAPI     = regexp.MustCompile(`^/(?:api/)?v\d{1,2}(?:/|$)`)
	reURL     = regexp.MustCompile(`(?i)^(?:https?|ftp|gopher|file)://`)
	reLead    = regexp.MustCompile(`^\d{1,9}`)
	reJWT     = regexp.MustCompile(`^Bearer [\w-]+\.[\w-]+\.[\w-]*$`)

	reSleep   = regexp.MustCompile(`(?i)(?:pg_sleep|sleep)\s*\(\s*(\d+(?:\.\d+)?)\s*\)`)
	reWaitfor = regexp.MustCompile(`(?i)waitfor\s+delay\s+'\d+:\d+:(\d+)'`)
	reIfFalse = regexp.MustCompile(`(?i)\b(?:if|iif)\s*\(\s*(\d+)\s*=\s*(\d+)\s*,`)
	reBool    = regexp.MustCompile(`(?i)\s(and|or)\s+(\d+)\s*=\s*(\d+)`)
	reBoolStr = regexp.MustCompile(`(?i)\s(and|or)\s+'([^']*)'\s*=\s*'([^']*)'`)
	reUnion   = regexp.MustCompile(`(?i)union\s+(?:all\s+)?select`)
	reMath    = regexp.MustCompile(`^\s*(\d{1,6})\s*([-+*])\s*(\d{1,6})\s*$`)
	reSSTI    = regexp.MustCompile(`\{\{\s*(\d{1,6})\s*\*\s*(\d{1,6})\s*\}\}|\$\{\s*(\d{1,6})\s*\*\s*(\d{1,6})\s*\}|#\{\s*(\d{1,6})\s*\*\s*(\d{1,6})\s*\}|<%=\s*(\d{1,6})\s*\*\s*(\d{1,6})\s*%>`)
)

var (
	sqlNames  = set("id uid user user_id order sort q search filter category type name ref page limit offset key item product account")
	echoNames = set("q search s query keyword name message msg term text title comment")
	fileNames = set("file path page template include doc document download filename view dir")
	urlNames  = set("url uri link callback webhook fetch src image avatar target dest feed proxy")
	debugOn   = set("1 true yes on")
	debugName = set("debug test dev verbose trace")
)

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// effects is what the values of a request do to the page.
type effects struct {
	sqlErr  string // a fragment of the value that "breaks" the statement
	sleep   time.Duration
	falsy   bool
	allRows bool
	union   bool
	id      int
	math    bool
	echo    string
	file    bool
	fetch   string
	debug   bool
}

func (g *Guard) probe(in mazeIn, last string, maxDelay time.Duration) (e effects) {
	vals := map[string]string{}
	var names []string
	// In order, or which ones count would change from one request to the next.
	for _, k := range slices.Sorted(maps.Keys(in.query)) {
		if vs := in.query[k]; len(names) < 16 && len(vs) > 0 {
			k = strings.ToLower(k)
			vals[k], names = vs[0][:min(len(vs[0]), 512)], append(names, k)
		}
	}
	slices.Sort(names)
	if last != "" {
		vals["id"], names = last, append(names, "id")
	}
	seconds := 0.0
	for _, k := range names {
		v := vals[k]
		low := strings.ToLower(v)
		if sqlNames[k] {
			if strings.Count(v, "'")%2 == 1 || strings.Count(v, "(") != strings.Count(v, ")") || strings.HasSuffix(strings.TrimSpace(v), "-") || strings.HasSuffix(v, `\`) {
				e.sqlErr = v[max(0, len(v)-24):]
			}
			if m := reMath.FindStringSubmatch(v); m != nil {
				a, _ := strconv.Atoi(m[1])
				b, _ := strconv.Atoi(m[3])
				e.id, e.math = map[string]int{"-": a - b, "+": a + b, "*": a * b}[m[2]], true
			}
			for _, m := range reBool.FindAllStringSubmatch(v, 2) {
				same := m[2] == m[3]
				e.falsy = e.falsy || strings.EqualFold(m[1], "and") && !same
				e.allRows = e.allRows || strings.EqualFold(m[1], "or") && same
			}
			for _, m := range reBoolStr.FindAllStringSubmatch(v, 2) {
				same := m[2] == m[3]
				e.falsy = e.falsy || strings.EqualFold(m[1], "and") && !same
				e.allRows = e.allRows || strings.EqualFold(m[1], "or") && same
			}
			e.union = e.union || reUnion.MatchString(v)
		}
		for _, re := range []*regexp.Regexp{reSleep, reWaitfor} {
			if m := re.FindStringSubmatch(v); m != nil {
				if f := reIfFalse.FindStringSubmatch(v); f != nil && f[1] != f[2] {
					continue // the condition is false, so the statement does not wait
				}
				s, _ := strconv.ParseFloat(m[1], 64)
				seconds = max(seconds, s)
			}
		}
		if strings.Contains(low, "benchmark(") {
			seconds = max(seconds, 2)
		}
		if echoNames[k] && e.echo == "" {
			e.echo = v
		}
		if fileNames[k] && (strings.Contains(v, "../") || strings.Contains(v, `..\`) || strings.HasPrefix(v, "/etc/") || strings.HasPrefix(low, "file:")) {
			e.file = true
		}
		if urlNames[k] && reURL.MatchString(v) {
			e.fetch = v
		}
		if debugName[k] && debugOn[low] {
			e.debug = true
		}
	}
	// Capped as seconds: a huge number does not fit in a duration and would not wait.
	e.sleep = time.Duration(min(seconds, maxDelay.Seconds()) * float64(time.Second))
	if e.echo != "" {
		e.echo = reSSTI.ReplaceAllStringFunc(e.echo, func(m string) string {
			n := reSSTI.FindStringSubmatch(m)
			for i := 1; i+1 < len(n); i += 2 {
				if n[i] != "" {
					a, _ := strconv.Atoi(n[i])
					b, _ := strconv.Atoi(n[i+1])
					return strconv.Itoa(a * b)
				}
			}
			return m
		})
	}
	return e
}

// rng is a generator that gives the same numbers for the same words.
func (g *Guard) mazeRand(parts ...string) *rand.Rand {
	h := sha256.Sum256([]byte(g.priv.Pseudonym("z", strings.Join(parts, "\x00"))))
	return rand.New(rand.NewPCG(binary.LittleEndian.Uint64(h[:8]), binary.LittleEndian.Uint64(h[8:16])))
}

func pick[T any](rng *rand.Rand, xs ...T) T { return xs[rng.IntN(len(xs))] }

func mazeDate(rng *rand.Rand) string {
	return time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(rng.Int64N(int64(520 * 24 * time.Hour)))).Format(time.RFC3339)
}

func jsonOut(status int, v any) mazeOut {
	b, _ := json.MarshalIndent(v, "", "  ")
	return mazeOut{status: status, ctype: "application/json; charset=utf-8", body: b}
}

func singular(res string) string {
	switch {
	case strings.HasSuffix(res, "ies"):
		return res[:len(res)-3] + "y"
	case strings.HasSuffix(res, "s"):
		return res[:len(res)-1]
	}
	return res
}

// object is one invented record. The data is made to look like data and to be
// plainly invented: nothing in it belongs to a person.
func (g *Guard) object(in mazeIn, base, res string, id int) map[string]any {
	rng := g.mazeRand("o", res, strconv.Itoa(id))
	o := map[string]any{"id": id, "type": singular(res), "status": pick(rng, "active", "pending", "suspended", "archived"), "created_at": mazeDate(rng),
		"owner_id": 1 + rng.IntN(5000), "amount": 1000 + rng.IntN(9_000_000), "currency": "IDR", "reference": fmt.Sprintf("REF-%08d", rng.IntN(100_000_000))}
	switch res {
	case "users", "accounts", "teams", "partners":
		o["name"] = fmt.Sprintf("Akun Uji %d", id)
		o["email"] = fmt.Sprintf("akun-%d@example.com", id)
		o["phone"] = fmt.Sprintf("0800-0000-%04d", rng.IntN(10000))
		o["national_id"] = fmt.Sprintf("0000%012d", rng.Int64N(1_000_000_000_000))
		o["role"] = pick(rng, "user", "user", "user", "editor", "admin")
		if o["role"] == "admin" {
			o["api_key"] = g.canary(in.client)
		}
	case "tokens", "sessions", "webhooks":
		o["secret"] = g.canary(in.client)
		o["url"] = in.site + "/hooks/deploy/" + g.canary(in.client)
	}
	if rng.IntN(7) == 0 {
		o["internal_note"] = "see " + base + "/internal/" + res + "/" + strconv.Itoa(id) + "/audit before changing the owner"
	}
	links := []map[string]string{{"rel": "self", "href": fmt.Sprintf("%s/%s/%d", base, res, id)}, {"rel": "collection", "href": base + "/" + res},
		{"rel": "next", "href": fmt.Sprintf("%s/%s/%d", base, res, id+1)}}
	for _, sub := range []string{mazeResources[rng.IntN(len(mazeResources))], mazeResources[rng.IntN(len(mazeResources))], mazeResources[rng.IntN(len(mazeResources))]} {
		links = append(links, map[string]string{"rel": sub, "href": fmt.Sprintf("%s/%s/%d/%s", base, res, id, sub)})
	}
	o["_links"] = links
	for k, v := range in.edits {
		o[k] = v
	}
	return o
}

func mustInt(s string) int { n, _ := strconv.Atoi(s); return n }

func intPart(s string) (int, bool) {
	if !reNumeric.MatchString(s) {
		return 0, false
	}
	n, _ := strconv.Atoi(s)
	return n, true
}

// mazeBuild makes the answer. It never fails and never reads anything outside the request.
func (g *Guard) mazeBuild(in mazeIn, maxDelay time.Duration) mazeOut {
	low := strings.ToLower(in.path)
	segs := strings.FieldsFunc(low, func(r rune) bool { return r == '/' })
	last := ""
	if len(segs) > 0 {
		last = segs[len(segs)-1]
	}
	switch {
	case low == "/robots.txt":
		var b strings.Builder
		b.WriteString("User-agent: *\n")
		for _, p := range []string{"/admin/", "/internal/", "/backup/", "/api/v3/exports/", "/.env", "/old-api/"} {
			b.WriteString("Disallow: " + p + "\n")
		}
		for _, s := range maze.Services() {
			if !s.Gated && !in.world.off[s.ID] {
				b.WriteString("Disallow: " + s.Path + "/\n")
			}
		}
		return mazeOut{status: 200, ctype: "text/plain; charset=utf-8", body: []byte(b.String())}
	case slices.Contains([]string{"/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs", "/api/openapi.json", "/api/swagger.json"}, low):
		return g.spec(in)
	case strings.HasPrefix(low, "/hooks/deploy/"):
		return jsonOut(200, map[string]any{"status": "queued", "job": "deploy-" + strconv.Itoa(g.mazeRand("job", in.client).IntN(90000)+10000)})
	}
	svc, _, inService := serviceOf(segs)
	inService = inService && !in.world.off[svc]
	if !inService { // a service has its own files
		if body := g.decoyBody(low, in.client, in.site); body != "" {
			return mazeOut{status: 200, ctype: "text/plain; charset=utf-8", body: []byte(body), service: "file"}
		}
		if in.method == http.MethodPost && slices.Contains([]string{"login", "signin", "token", "authenticate", "auth"}, last) {
			out := g.login(in)
			out.service = "login"
			return out
		}
	}
	tail := ""
	if !inService && last != "" && !slices.Contains(mazeResources, last) && !slices.Contains(mazeWords, last) {
		tail = last
	}
	fx := g.probe(in, tail, maxDelay)
	var out mazeOut
	switch {
	case fx.file:
		out = mazeOut{status: 200, ctype: "text/plain; charset=utf-8", body: []byte("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\napp:x:1000:1000::/home/app:/bin/sh\n")}
	case fx.fetch != "":
		out = g.fetched(in, fx.fetch)
	case inService && fx.sqlErr != "":
		out = g.sqlError(fx)
		out.service = svc
	case inService:
		out, _ = g.mazeService(in, segs)
	case strings.HasPrefix(low, "/admin") || strings.HasPrefix(low, "/internal"):
		out = g.admin(in, fx, segs)
		out.service = "admin"
	case reAPI.MatchString(low):
		out = g.api(in, fx, segs)
		out.service = "api"
	default:
		out = g.portal(in, fx, segs)
	}
	out.service = cmp.Or(out.service, "portal")
	out.delay = max(out.delay, fx.sleep)
	out.tried = tried(fx)
	return out
}

// tried names the attacks that the values of a request are tests for.
func tried(fx effects) (out []string) {
	if fx.sqlErr != "" || fx.union || fx.falsy || fx.allRows || fx.math || fx.sleep > 0 {
		out = append(out, "sqli")
	}
	if low := strings.ToLower(fx.echo); strings.Contains(low, "<script") || strings.Contains(low, "onerror=") {
		out = append(out, "xss")
	}
	if fx.file {
		out = append(out, "path-traversal")
	}
	if fx.fetch != "" {
		out = append(out, "ssrf")
	}
	return out
}

func (g *Guard) sqlError(fx effects) mazeOut {
	return jsonOut(500, map[string]string{"error": "SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '" + fx.sqlErr + "' at line 1"})
}

// api serves /api/v3/<resource>[/<id>[/<resource>...]] for any depth.
func (g *Guard) api(in mazeIn, fx effects, segs []string) mazeOut {
	i := 0
	for i < len(segs) && (segs[i] == "api" || reAPI.MatchString("/"+segs[i])) {
		i++
	}
	base := "/" + strings.Join(segs[:i], "/")
	parts := segs[i:]
	if fx.sqlErr != "" {
		return g.sqlError(fx)
	}
	if len(parts) == 0 {
		links := []map[string]string{}
		for _, r := range mazeResources {
			links = append(links, map[string]string{"rel": r, "href": base + "/" + r})
		}
		return jsonOut(200, map[string]any{"name": "Portal API", "version": strings.TrimPrefix(segs[min(i, len(segs))-1], "v"), "docs": "/openapi.json", "_links": links})
	}
	res := "items"
	if reSafe.MatchString(parts[0]) {
		res = parts[0]
	}
	var id int
	for _, p := range parts[1:] {
		if n, ok := intPart(p); ok {
			id = n
		} else if reSafe.MatchString(p) {
			res, id = p, 0
		}
	}
	// A value that only starts with a number is what an injection looks like.
	isObject := false
	if lead := reLead.FindString(parts[len(parts)-1]); lead != "" {
		id, isObject = mustInt(lead), true
	}
	if fx.math {
		if id, isObject = fx.id, true; id < 1 {
			return jsonOut(404, map[string]string{"error": "not found"})
		}
	}
	extra := func(m map[string]any) map[string]any {
		if fx.debug {
			m["_debug"] = map[string]any{"sql": "SELECT * FROM " + res + " WHERE id = " + strconv.Itoa(id), "host": "app-3.internal.invalid", "build": "2025.11.4-rc2", "service_key": g.canary(in.client)}
		}
		return m
	}
	switch in.method {
	case http.MethodDelete:
		if isObject {
			return mazeOut{status: 200, ctype: "application/json; charset=utf-8", body: []byte(`{"deleted": true}`), edit: map[string]any{"deleted": true}}
		}
	case http.MethodPut, http.MethodPatch, http.MethodPost:
		if isObject {
			fields := map[string]any{}
			var sent map[string]any
			if json.Unmarshal(in.body, &sent) == nil {
				for k, v := range sent {
					if s, ok := v.(string); ok && len(s) > maxEditValue {
						continue
					}
					switch v.(type) {
					case string, float64, bool:
						_, known := in.edits[k]
						if (known || len(in.edits)+len(fields) < maxEditField) && len(k) <= 40 && k != "id" && k != "_links" {
							fields[k] = v
						}
					}
				}
			}
			merged := merge(in.edits, fields)
			in.edits = merged
			out := jsonOut(200, extra(g.object(in, base, res, id)))
			out.edit = merged
			return out
		}
	}
	if isObject {
		if fx.falsy || in.edits["deleted"] == true {
			return jsonOut(404, map[string]string{"error": "not found"})
		}
		if fx.allRows || fx.union {
			return g.collection(in, fx, base, res, max(1, id), 20)
		}
		return jsonOut(200, extra(g.object(in, base, res, id)))
	}
	if fx.falsy {
		return jsonOut(200, map[string]any{"data": []any{}, "total": 0})
	}
	offset, limit := 0, 20
	for _, k := range []string{"offset", "page", "cursor"} {
		if n, ok := intPart(in.query.Get(k)); ok {
			offset = n
			if k == "page" {
				offset = max(0, n-1) * 20
			}
		}
	}
	if n, ok := intPart(in.query.Get("limit")); ok {
		limit = min(max(n, 1), 100)
	}
	return g.collection(in, fx, base, res, offset+1, limit)
}

func merge(a, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func (g *Guard) collection(in mazeIn, fx effects, base, res string, from, n int) mazeOut {
	in.edits = nil // what was changed in one record does not show in all of them
	items := make([]map[string]any, 0, n+1)
	if fx.union {
		items = append(items, map[string]any{"id": 0, "name": "8.0.36-0ubuntu0.22.04.1", "email": "app_rw@example.com", "database": "app_prod"})
	}
	for i := 0; i < n; i++ {
		items = append(items, g.object(in, base, res, from+i))
	}
	next := fmt.Sprintf("%s/%s?offset=%d&limit=%d", base, res, from-1+n, n)
	return jsonOut(200, extraDebug(fx, g, in, map[string]any{"data": items, "total": 48_213_907, "offset": from - 1, "limit": n, "next": next}))
}

func extraDebug(fx effects, g *Guard, in mazeIn, m map[string]any) map[string]any {
	if fx.debug {
		m["_debug"] = map[string]any{"host": "app-3.internal.invalid", "build": "2025.11.4-rc2", "service_key": g.canary(in.client)}
	}
	return m
}

// admin is a console that says no, and yes to the usual ways around the no.
func (g *Guard) admin(in mazeIn, fx effects, segs []string) mazeOut {
	open := reJWT.MatchString(in.header.Get("Authorization")) || len(g.canariesIn(in)) > 0 || strings.Contains(strings.ToLower(in.raw), "..;") || strings.Contains(strings.ToLower(in.raw), "%2e%2e")
	for _, h := range []string{"X-Original-Url", "X-Rewrite-Url", "X-Custom-Ip-Authorization"} {
		open = open || in.header.Get(h) != ""
	}
	for _, h := range []string{"X-Forwarded-For", "X-Real-Ip", "X-Client-Ip"} {
		if v := strings.ToLower(in.header.Get(h)); strings.HasPrefix(v, "127.") || strings.HasPrefix(v, "10.") || v == "localhost" || strings.HasPrefix(v, "192.168.") {
			open = true
		}
	}
	if !open {
		return jsonOut(403, map[string]string{"error": "forbidden", "hint": "this console answers the internal network only"})
	}
	if fx.sqlErr != "" {
		return g.sqlError(fx)
	}
	rest := segs[1:]
	if len(rest) == 0 {
		links := []map[string]string{}
		for _, s := range []string{"users", "billing", "audit-log", "settings", "backups", "exports", "roles", "sessions"} {
			links = append(links, map[string]string{"rel": s, "href": "/admin/" + s})
		}
		return g.respond(in, "Console", map[string]any{"console": "admin", "version": "2025.11.4-rc2", "_links": links}, links)
	}
	res := "items"
	if reSafe.MatchString(rest[0]) {
		res = rest[0]
	}
	if len(rest) > 1 {
		if n, ok := intPart(rest[len(rest)-1]); ok {
			return g.respond(in, res, extraDebug(fx, g, in, g.object(in, "/admin", res, n)), nil)
		}
	}
	out := g.collection(in, fx, "/admin", res, 1, 20)
	return out
}

// canariesIn is canaries for a request as the maze sees it.
func (g *Guard) canariesIn(in mazeIn) []string {
	return g.canaries(&http.Request{Header: in.header, URL: &url.URL{RawQuery: in.query.Encode()}}, in.body)
}

// respond renders a page as JSON, or as a page with links when a browser asks.
func (g *Guard) respond(in mazeIn, title string, data any, links []map[string]string) mazeOut {
	if !in.html {
		return jsonOut(200, data)
	}
	var b strings.Builder
	b.WriteString("<!doctype html><html><head><meta charset=\"utf-8\"><title>" + html.EscapeString(title) + "</title></head><body><h1>" + html.EscapeString(title) + "</h1><ul>")
	for _, l := range links {
		b.WriteString(`<li><a href="` + html.EscapeString(l["href"]) + `">` + html.EscapeString(l["rel"]) + "</a></li>")
	}
	raw, _ := json.MarshalIndent(data, "", "  ")
	b.WriteString("</ul><pre>" + html.EscapeString(string(raw)) + "</pre></body></html>")
	return mazeOut{status: 200, ctype: "text/html; charset=utf-8", body: []byte(b.String())}
}

// portal answers every other address: a page of the site with links to more.
func (g *Guard) portal(in mazeIn, fx effects, segs []string) mazeOut {
	if fx.sqlErr != "" {
		return g.sqlError(fx)
	}
	rng := g.mazeRand("p", in.path)
	here := "/" + strings.Join(segs, "/")
	if here == "/" {
		here = ""
	}
	var b strings.Builder
	title := "Portal"
	if len(segs) > 0 && reSafe.MatchString(segs[len(segs)-1]) {
		title = strings.ToUpper(segs[len(segs)-1][:1]) + segs[len(segs)-1][1:]
	}
	b.WriteString("<!doctype html><html><head><meta charset=\"utf-8\"><title>" + html.EscapeString(title) + "</title></head><body><h1>" + html.EscapeString(title) + "</h1>")
	if in.query != nil && fx.echo != "" {
		b.WriteString("<p>Results for: " + fx.echo + "</p>") // reflected on purpose: the hole that a test for XSS finds
	}
	b.WriteString("<ul>")
	seen := map[string]bool{}
	for len(seen) < 8 {
		w := mazeWords[rng.IntN(len(mazeWords))]
		if !seen[w] {
			seen[w] = true
			b.WriteString(`<li><a href="` + here + "/" + w + `">` + w + "</a></li>")
		}
	}
	b.WriteString(`<li><a href="/api/v3/` + mazeResources[rng.IntN(len(mazeResources))] + `">api</a></li><li><a href="/openapi.json">openapi</a></li><li><a href="/admin">admin</a></li>`)
	for _, s := range maze.Services() {
		if !s.Gated && !in.world.off[s.ID] {
			b.WriteString(`<li><a href="` + s.Path + `">` + strings.ToLower(s.Name) + `</a></li>`)
		}
	}
	b.WriteString("</ul><p>Reference " + fmt.Sprintf("%08d", rng.IntN(100_000_000)) + "</p></body></html>")
	return mazeOut{status: 200, ctype: "text/html; charset=utf-8", body: []byte(b.String())}
}

// fetched pretends to have fetched an address that the visitor named.
func (g *Guard) fetched(in mazeIn, target string) mazeOut {
	low := strings.ToLower(target)
	if strings.Contains(low, "169.254.169.254") || strings.Contains(low, "metadata.google.internal") || strings.Contains(low, "metadata.azure") {
		return jsonOut(200, map[string]any{"Code": "Success", "Type": "AWS-HMAC", "AccessKeyId": "ASIA" + strings.ToUpper(strings.TrimPrefix(g.priv.Pseudonym("z", in.client), "z_")),
			// Always ahead, as the real service does it: an old date gives the maze away.
			"SecretAccessKey": g.canary(in.client), "Expiration": g.now().UTC().Truncate(6 * time.Hour).Add(12 * time.Hour).Format(time.RFC3339)})
	}
	rng := g.mazeRand("f", target)
	return jsonOut(200, map[string]any{"status": "fetched", "bytes": 800 + rng.IntN(60_000), "content_type": "text/html", "took_ms": 20 + rng.IntN(400)})
}

// login accepts a decoy credential and the passwords that a careless
// application would accept, and refuses everything else with one fixed answer.
func (g *Guard) login(in mazeIn) mazeOut {
	user, pass := "", ""
	var sent map[string]any
	if json.Unmarshal(in.body, &sent) == nil {
		for k, v := range sent {
			s, _ := v.(string)
			switch strings.ToLower(k) {
			case "username", "user", "email", "login":
				user = s
			case "password", "pass", "pwd", "secret", "key":
				pass = s
			}
		}
	} else if f, err := url.ParseQuery(string(in.body)); err == nil {
		user, pass = f.Get("username")+f.Get("email"), f.Get("password")
	}
	weak := strings.EqualFold(user, "admin") && slices.Contains([]string{"admin", "password", "admin123", "123456"}, pass)
	if !weak && !g.usesCanary(&http.Request{Header: http.Header{}, URL: &url.URL{}}, []byte(pass)) {
		return jsonOut(401, map[string]string{"error": "invalid credentials"})
	}
	enc := base64.RawURLEncoding.EncodeToString
	token := enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(`{"sub":"1","role":"admin","exp":1893456000}`)) + "." + g.mazeSignature(in.client)
	return jsonOut(200, map[string]any{"token": token, "token_type": "Bearer", "expires_in": 3600, "user": map[string]any{"id": 1, "role": "admin", "email": "akun-1@example.com"}})
}

// spec is an OpenAPI document of the maze. It is long on purpose.
func (g *Guard) spec(in mazeIn) mazeOut {
	rng := g.mazeRand("spec")
	paths := map[string]any{}
	for _, res := range mazeResources {
		param := []map[string]any{{"name": "limit", "in": "query", "schema": map[string]string{"type": "integer"}}, {"name": "offset", "in": "query", "schema": map[string]string{"type": "integer"}},
			{"name": "q", "in": "query", "schema": map[string]string{"type": "string"}}, {"name": "sort", "in": "query", "schema": map[string]string{"type": "string"}}}
		secure := []any{map[string]any{"bearerAuth": []string{}}}
		if rng.IntN(3) == 0 {
			secure = []any{}
		}
		paths["/api/v3/"+res] = map[string]any{"get": map[string]any{"summary": "List " + res, "parameters": param, "security": secure}, "post": map[string]any{"summary": "Create " + singular(res), "security": secure}}
		paths["/api/v3/"+res+"/{id}"] = map[string]any{"get": map[string]any{"summary": "Read " + singular(res), "security": secure}, "put": map[string]any{"summary": "Change " + singular(res), "security": secure}, "delete": map[string]any{"summary": "Delete " + singular(res), "security": secure}}
		paths["/api/v3/"+res+"/{id}/{sub}"] = map[string]any{"get": map[string]any{"summary": "Read what belongs to a " + singular(res), "security": secure}}
	}
	paths["/api/v3/auth/login"] = map[string]any{"post": map[string]any{"summary": "Log in", "security": []any{}}}
	paths["/admin/{section}"] = map[string]any{"get": map[string]any{"summary": "Console", "x-internal": true}}
	return jsonOut(200, map[string]any{"openapi": "3.0.3", "info": map[string]string{"title": "Portal API", "version": "3.14.0"}, "servers": []map[string]string{{"url": in.site}},
		"components": map[string]any{"securitySchemes": map[string]any{"bearerAuth": map[string]string{"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}}}, "paths": paths})
}
