package behaviour

import (
	"math"
	"regexp"
	"strings"
	"time"
)

// Outcome is what happened to a request.
type Outcome struct {
	Status   int
	Score    float64 // fused score of the decision
	Denied   bool    // the gateway answered instead of the upstream
	Hasty    bool    // ...only because there were too many requests, which is not held against anybody
	Excused  bool    // the cause lies elsewhere, so it is not held against an established visitor
	Location string  // where a redirect leads, path and query
	HTML     bool    // the answer is a page
	Refusal  bool    // the text of the answer says that a login failed, or asks for the password again
	Declined bool    // the application says that its own safeguard refused
	Field    string  // the field whose content was refused, or would have been
	// Status 0 means that nobody knows what the application answered.
}

// Effect is what the tracker concluded.
type Effect struct {
	Excused bool   // the refusal does not count
	Opened  string // records of this route are no longer taken for private
	// Unguarded is a function that answered without a login for the first time.
	Unguarded string
}

// After feeds the outcome back into history.
func (t *Tracker) After(v *Visit, route string, o Outcome) (e Effect) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	a, addr := t.get(v.Client), t.get(v.Address)
	trusted := a.trusted(now)
	if v.BodyKey != "" {
		if a.inflight[v.BodyKey]--; a.inflight[v.BodyKey] <= 0 {
			delete(a.inflight, v.BodyKey)
		}
	}
	a.reqs++
	if o.Hasty {
		a.last, addr.last = now, now
		return
	}
	if o.Excused && trusted && a.excuse(now) {
		a.last, addr.last = now, now
		return Effect{Excused: true}
	}
	// Risk decays with time and accumulates like independent evidence.
	// A doubtful word that somebody writes again and again adds nothing new.
	carried := a.risk * decay(now.Sub(a.last), riskHalf)
	if v.habit && o.Score < .6 {
		o.Score = 0
	}
	a.risk = 1 - (1-carried)*(1-.5*max(0, o.Score-.3))
	a.last, addr.last = now, now
	if o.Field != "" {
		if where, value, ok := valueOf(v.Req, o.Field); ok {
			h := hashOf(value)
			a.refusedIn(route+" "+where, h, now)
			addr.refusedIn(route+" "+where, h, now)
		}
	}
	if o.Denied {
		a.denied++
		a.refused = now
		return // the upstream never judged this request
	}
	if o.Status == 0 {
		return
	}
	if o.Declined && (t.asks[route] || len(t.asks) < 100) {
		t.asks[route] = true
		a.decline(route, now)
		addr.decline(route, now)
		if who, _ := t.identity(v); who != v.Client {
			t.get(who).decline(route, now)
		}
	}
	ok := o.Status >= 200 && o.Status < 400
	path := clip(v.Req.Path)

	if v.User != "" {
		t.loggedIn(a, addr, v, path, o, now)
	}
	if (v.User == "" || v.Basic) && !static(v.Req.Path) {
		t.looked(a, addr, v, route, path, o.Status, trusted, now)
	}

	if ok && o.Status < 300 && !o.HTML {
		e.Unguarded = t.unguarded(v, route)
	}
	if o.Status == 200 {
		a.harvested(path)
	}
	if ok && o.Score < .2 {
		if a.clean++; a.trusted(now) {
			t.settle(a)
			t.settle(addr)
		}
		t.learnPath(v.Req.Path)
		if a.risk < .3 {
			seen := t.route(route)
			seen.learn(v.Client, v.Address, v.Req.Fields)
			seen.learnBody(bodyKind(v.Req))
			for _, rec := range v.records {
				t.learnOwner(a, rec, v)
			}
		}
	}
	if ok {
		e.Opened = t.contest(v, trusted, now)
		for _, rec := range v.records {
			t.settleOwner(a, addr, rec, v)
		}
	}
	return e
}

// loggedIn learns from the answer to a login.
func (t *Tracker) loggedIn(a, addr *actor, v *Visit, path string, o Outcome, now time.Time) {
	failed, ok := t.verdict(v, path, o)
	if v.Nameless {
		// Nobody can say which account it was, so all of them count as one. A
		// success may belong to another account than the failures before it.
		switch weight := .25; { // an office logs in from one address
		case failed:
			a.failed(v.User, 1, now)
			addr.failed(v.User, weight, now)
		case ok:
			for _, x := range []*actor{a, addr} {
				if n := x.userFails[v.User].left(now); n > 1 {
					x.userFails[v.User] = tries{n: n - 1, at: now}
				} else {
					delete(x.userFails, v.User)
				}
			}
		}
		return
	}
	a.attempt(v.User, v.Secret, failed, ok, now)
	addr.attempt(v.User, v.Secret, failed, ok, now)
	if a.reuses(v.Secret, v.User) && !ok {
		failed = true // one password for many accounts, and nobody knows what the site said
	}
	switch {
	case failed:
		w := t.victims[v.User]
		if w == nil || now.Sub(w.since) > 6*time.Hour {
			if len(t.victims) > 50000 {
				t.victims = map[string]*victim{}
			}
			w = &victim{actors: set{}, since: now}
			t.victims[v.User] = w
		}
		w.actors.add(v.Client, 256)
	case !ok:
		return
	}
	if a.users.add(v.User, 4096) {
		a.login.add(failed, 1)
	}
	if addr.users.add(v.User, 4096) {
		addr.login.add(failed, 1)
	}
}

// reRefusedLogin matches the address to which a site sends somebody whose login
// failed.
var reRefusedLogin = regexp.MustCompile(`(?i)[?&#](?:[\w-]*(?:error|err|fail(?:ed|ure)?|invalid|denied|gagal|salah))\b`)

// verdict tells whether a login worked, or neither when that is not clear.
// Programs answer with a status such as 401 or say it in the text. A site with
// an ordinary form sends the browser on when the password was right, or shows
// another page, and asks for the password again when it was wrong.
func (t *Tracker) verdict(v *Visit, path string, o Outcome) (failed, ok bool) {
	d := t.doors[path]
	note := func(d door) {
		if _, known := t.doors[path]; known || len(t.doors) < 1000 {
			t.doors[path] = d
		}
	}
	switch s := o.Status; {
	case s == 401:
		return true, false
	case v.Basic:
		return false, s < 400
	case s == 400 || s == 403 || s == 422 || s == 429:
		return true, false
	case s >= 300 && s < 400:
		to, _, _ := strings.Cut(o.Location, "?")
		if to != "" && strings.TrimSuffix(to, "/") == strings.TrimSuffix(path, "/") || reRefusedLogin.MatchString(o.Location) {
			return true, false
		}
		if v.Form {
			d.redirects++
			note(d)
		}
		return false, true
	case s >= 200 && s < 300:
		if !o.HTML {
			return o.Refusal, !o.Refusal
		}
		if !o.Refusal {
			d.pages++
			note(d)
			return false, false
		}
		// The menu of a site may ask for a password on every page. Whether this
		// means anything is known once a login has ended differently.
		return d.redirects >= 1 || d.pages >= 3, false
	}
	return false, false
}

// looked learns from the answer to every other request who finds what exists.
func (t *Tracker) looked(a, addr *actor, v *Visit, route, path string, status int, trusted bool, now time.Time) {
	ok := status >= 200 && status < 400
	notFound := status == 404 || status == 410
	if notFound && trusted {
		remember(t.broken, path, v.Client)
	}
	// A path that several established users also miss is a broken link on our
	// own site, not a probe. A 401 says nothing about whether something exists.
	if status != 401 && len(t.broken[path]) < 3 {
		fail := !ok && (notFound || status == 403 || status == 405 || status == 400)
		if a.seen.add(path, 8192) {
			if ok {
				a.hits++
			} else if notFound {
				t.missed(a, v, route, now)
			}
			a.scan.add(fail, 1)
		}
		if addr.seen.add(path, 8192) {
			addr.scan.add(fail, 1)
		}
	}
	function := v.Req.Method + " " + path
	switch {
	case status == 401 || status == 403 || status == 405:
		if trusted {
			remember(t.closed, function, v.Client)
		}
		// The same for a page that asks for things its visitors may not have.
		if len(t.closed[function]) >= 3 {
			return
		}
		weight := 1.0
		if status == 401 {
			// Everything is answered like this when a session has ended, so it
			// counts only where nobody has ever got in, and little.
			if weight = .15; t.routes[route] != nil {
				return
			}
		}
		if a.seen.add("priv "+function, 8192) {
			a.priv.add(true, weight)
		}
		if addr.seen.add("priv "+function, 8192) {
			addr.priv.add(true, weight)
		}
	case ok && a.seen.add("ok "+v.Req.Method+" "+route, 8192):
		a.priv.add(false, 1)
	}
}

func remember(m map[string]set, key, who string) {
	s := m[key]
	if s == nil {
		if len(m) >= 10000 {
			return
		}
		s = set{}
		m[key] = s
	}
	s.add(who, 8)
}

func decay(d, half time.Duration) float64 {
	if d <= 0 {
		return 1
	}
	return math.Exp2(-float64(d) / float64(half))
}

func static(p string) bool {
	for _, ext := range []string{".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".map", ".mp4", ".webm", ".avif"} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}
