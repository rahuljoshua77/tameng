package behaviour

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/inspect"
)

// probe remembers which rule a request touched and returns how many different
// ones there were within a day, or 0 for a request that touched none. A request
// adds one at most, because a single payload often touches several rules. People
// send a doubtful text now and then; only somebody who looks for a hole sends
// one kind after the other.
func (a *actor) probe(rules []string, now time.Time) (kinds int, fresh bool) {
	if a.probes == nil {
		a.probes = map[string]time.Time{}
	}
	return touch(a.probes, rules, now)
}

// odd is the same for the structure of requests. It does not count kinds,
// because a program that encodes twice is not looking for anything.
func (a *actor) odd(rules []string, now time.Time) (fresh bool) {
	if a.oddities == nil {
		a.oddities = map[string]time.Time{}
	}
	_, fresh = touch(a.oddities, rules, now)
	return fresh
}

func touch(seen map[string]time.Time, rules []string, now time.Time) (kinds int, fresh bool) {
	if len(rules) == 0 {
		return 0, false
	}
	for r, at := range seen {
		if now.Sub(at) > 24*time.Hour {
			delete(seen, r)
		}
	}
	next := rules[0]
	for _, r := range rules {
		if _, known := seen[r]; !known {
			next, fresh = r, true
			break
		}
	}
	seen[next] = now
	return len(seen), fresh
}

// wider combines what a client did itself with what its whole address did.
// Mobile carriers put thousands of people behind one address, so on an address
// with established users the others' behaviour slows a newcomer down at most,
// and it never counts against the established users themselves.
func (t *Tracker) wider(a, addr *actor, own, all float64) float64 {
	if all <= own || a.trusted(t.now()) {
		return own
	}
	if t.neighbours(addr) >= 2 {
		return max(own, min(all, .65))
	}
	return all
}

func (t *Tracker) neighbours(addr *actor) (n int) {
	now := t.now()
	for k := range addr.fps {
		if e, ok := t.actors[k]; ok {
			if x := e.Value.(*actor); x.trusted(now) && now.Sub(x.last) < 24*time.Hour {
				n++
			}
		}
	}
	return n
}

// Pre is what is known before the request is forwarded.
type Pre struct {
	Route   string
	Signals []core.Signal
	Slow    bool    // over the rate limit
	Risk    float64 // risk carried over from earlier requests, 0..1
	Trusted bool
	Types   map[string]string // learned type per field, for virtual patches
}

func bsig(rule, method string, fam core.Family, conf float64, where, ev string) core.Signal {
	return core.Signal{Rule: rule, Method: method, Family: fam, Confidence: conf, Where: where, Evidence: core.Evidence(ev)}
}

var paging = regexp.MustCompile(`(?i)^(?:limit|per_?page|page_?size|size|count|first|take|rows)$`)

// Before scores a request against history. Call After exactly once for each
// Before, even when the request was denied.
func (t *Tracker) Before(v *Visit) Pre {
	said := utterances(v)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	a, addr := t.get(v.Client), t.get(v.Address)
	addr.fps.add(v.Client, 256)
	route, id := t.template(v.Req.Method, v.Req.Path)
	p := Pre{Route: route, Trusted: a.trusted(now), Types: map[string]string{}}
	p.Risk = a.risk * decay(now.Sub(a.last), riskHalf)
	add := func(s core.Signal) { p.Signals = append(p.Signals, s) }
	session := v.Session
	if t.share(v, now) {
		v.Session = ""
	}
	if session != "" {
		if a.carries == nil {
			a.carries = set{}
		}
		a.carries.add(session, carrier)
	}
	if v.moved && v.Session != "" && !v.Staff && len(a.carries) < carrier && (!v.Token || v.Account != "") {
		// Recorded, and hardly more: some people do use one login in two places, and
		// a customer would be the one who is refused.
		add(bsig("session.moved", "session-theft", core.FamBehaviour, .4, "session", "used by another browser in another network while the first one is still active"))
	}

	// Rate: a token bucket that only slows down. Pictures and scripts cost little,
	// because one page brings along a hundred of them. Whoever is logged in has a
	// bucket of their own, or colleagues with the same browser would share one.
	price, bucket := 1.0, a
	if (v.Req.Method == "GET" || v.Req.Method == "HEAD") && static(v.Req.Path) {
		price = .1
	}
	who, known := t.identity(v)
	// A token is only a claim until the application reports the account, or the
	// same browser has kept using it. Otherwise a new made-up token with each
	// request would have a full bucket each time.
	if known && (t.accounts[v.Session] != "" || t.steady(v.Session)) {
		bucket = t.get(who)
	}
	bucket.tokens = min(t.cfg.Burst, bucket.tokens+now.Sub(bucket.refill).Seconds()*t.cfg.RPS)
	bucket.refill = now
	if bucket.tokens < price {
		p.Slow = true
		add(bsig("rate.burst", "rate-burst", core.FamBehaviour, .4, "actor", fmt.Sprintf("above %.0f requests per second", t.cfg.RPS)))
	} else {
		bucket.tokens -= price
	}

	// Scanning. The address-wide counter needs twice the evidence because many
	// people can share one address (an office, a mobile carrier).
	if c := t.wider(a, addr, a.scan.confidence(cusumLimit), addr.scan.confidence(2*cusumLimit)); c > 0 {
		if n := max(len(a.seen), len(addr.seen)); v.Req.Method == PortMethod {
			add(bsig("scan.ports", "port-scan", core.FamBehaviour, c, "actor", fmt.Sprintf("tried %d closed ports", n)))
		} else {
			add(bsig("scan.discovery", "content-discovery", core.FamBehaviour, c, "actor", fmt.Sprintf("tried %d different resources, most of them failed", n)))
		}
	}
	t.swarmSignal(a, route, now, add)
	a.harvestSignal(v.Req.Path, add)
	if c := t.wider(a, addr, a.priv.confidence(cusumLimit*.6), addr.priv.confidence(cusumLimit*1.5)); c > 0 {
		add(bsig("scan.privilege", "bfla", core.FamBehaviour, c, "actor", "denied again and again on different functions"))
	}

	// Trust-boundary games. Who claims another address each time wants to get
	// around a limit. The proxy of a company also names the person behind each
	// request, but the same people come back. The application never sees the header,
	// so it is recorded, and counts in full next to something else that is wrong.
	claims := 0.0
	if v.XFF != "" {
		a.claims++
		if a.xff.add(v.XFF, 64); len(a.xff) >= 4 && len(a.xff)*10 >= min(a.claims, 64)*9 {
			claims = .4
		}
		if len(a.xff) >= 4 && (len(a.userFails) > 0 || a.scan.s > stepFail || a.priv.s > stepFail || len(v.Probes) > 0) {
			claims = .8
		}
		if claims > 0 {
			add(bsig("xff.rotation", "xff-spoof", core.FamBehaviour, claims, "header:X-Forwarded-For", fmt.Sprintf("%d different addresses from one client", len(a.xff))))
		}
	}
	if v.Req.RawPath != v.Req.Path && v.Req.RawPath != v.Req.Path+"/" {
		path := clip(v.Req.Path)
		vs := a.variants[path]
		if vs == nil && len(a.variants) < 256 {
			vs = set{}
			a.variants[path] = vs
		}
		if vs != nil {
			vs.add(clip(reMatrix.ReplaceAllString(v.Req.RawPath, "")), 16)
			if len(vs) >= 3 {
				add(bsig("path.variants", "path-variant", core.FamBehaviour, .78, "path:", fmt.Sprintf("%d spellings of one path", len(vs))))
			}
		}
	}

	n, fresh := a.probe(v.Probes, now)
	v.habit = !a.odd(v.Oddities, now) && !fresh && len(v.Probes)+len(v.Oddities) > 0
	if (p.Slow || claims == .4) && len(v.Probes)+len(v.Oddities) == 0 {
		v.habit = true // a busy client is no more suspicious after an hour than after a minute
	}
	if n > 0 && fresh { // somebody who repeats himself is not looking for a hole
		if p.Trusted {
			n -= 3
		}
		if n >= 4 {
			add(bsig("probe.variety", "payload-probing", core.FamBehaviour, min(.9, .5+.1*float64(n-4)), "actor", fmt.Sprintf("tried %d different kinds of payload", n)))
		}
	}

	// Login abuse. The account under attack is never locked; only the actors are
	// judged, otherwise an attacker could lock out any user at will.
	if v.User != "" {
		if c := t.wider(a, addr, a.login.confidence(cusumLimit), addr.login.confidence(2.5*cusumLimit)); c > 0 {
			add(bsig("login.spray", "credential-attack", core.FamBehaviour, c, "actor", fmt.Sprintf("failed logins on %d different accounts", max(len(a.users), len(addr.users)))))
		}
		// A guesser who changes the browser with every attempt is still one
		// address, which needs twice the evidence.
		own, all := a.guessed(v.User, now), addr.guessed(v.User, now)
		sure := func(n, from int) float64 {
			if n < from {
				return 0
			}
			return min(.92, .6+.04*float64(n-from+1))
		}
		if c := t.wider(a, addr, sure(own, 6), sure(all, 12)); c > 0 {
			add(bsig("login.bruteforce", "credential-attack", core.FamBehaviour, c, "actor", fmt.Sprintf("%d failed logins on one account", max(own, all))))
		}
		if w := t.victims[v.User]; w != nil && !v.Nameless && now.Sub(w.since) < 6*time.Hour && len(w.actors) >= 6 && !p.Trusted {
			add(bsig("login.distributed", "credential-attack", core.FamBehaviour, .6, "account", fmt.Sprintf("%d different sources failed on the same account", len(w.actors))))
		}
	}

	r := t.routes[route]
	if r == nil {
		r = newRoute()
	}
	t.profileSignals(a, r, v, route, &p, now, add)
	t.shapeSignals(r, v, route, add)
	t.retrySignal(a, addr, v, route, now, add)

	person := a
	if who != v.Client {
		person = t.get(who)
	}
	t.declineSignal(route, a, person, addr, now, add)
	t.respellSignal(v, said, route, who, addr, now, add)

	// Object ownership.
	if until, ok := t.staff[who]; ok && now.Before(until) {
		v.Staff = true
	}
	v.records = t.recordsOf(v.Req, route, id)
	for i := range v.records {
		t.judgeRecord(a, addr, v, &v.records[i], now, add)
	}

	// Identical writes in flight at the same moment. Two is a double click.
	if v.BodyKey != "" {
		a.inflight[v.BodyKey]++
		if n := a.inflight[v.BodyKey]; n >= 3 {
			add(bsig("race.duplicate", "race", core.FamBehaviour, .78, "body", fmt.Sprintf("%d identical writes at the same time", n)))
		}
	}
	return p
}

// nameFamily groups the names that one script or one object brings along, such
// as cart.items.[].id, ns_st_ct and price2. A tool that guesses names walks
// through a word list, where hardly two belong together.
func nameFamily(name string) string {
	name, _, _ = strings.Cut(name, ".")
	name, _, _ = strings.Cut(name, "[")
	if p := strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '-' }); len(p) > 2 {
		name = p[0] + "_" + p[1]
	}
	return strings.TrimRight(name, "0123456789")
}

// guesses are the parameter names of a visitor that the route does not know. A
// script that measures a page sends the same names again and again; somebody who
// guesses has no reason to repeat one. So a name that comes back counts less,
// but not nothing, or sending everything twice would be a way around this.
type guesses struct {
	first map[string]int // name -> number of the request, -1 after it came back
	again int
}

// add reports whether the name is new.
func (g *guesses) add(name string, request int) bool {
	at, known := g.first[name]
	switch {
	case known:
		if at >= 0 && at != request {
			g.first[name] = -1
			g.again++
		}
		return false
	case len(g.first) >= 1024:
		return false
	}
	g.first[name] = request
	return true
}

func (g *guesses) count() int { return len(g.first) - g.again + g.again/4 }

func (t *Tracker) profileSignals(a *actor, r *routeStat, v *Visit, route string, p *Pre, now time.Time, add func(core.Signal)) {
	if !r.mature() {
		return
	}
	q, network := v.Req, v.Address
	for i := range q.Fields {
		f := &q.Fields[i]
		if !profiled(f) {
			continue
		}
		key := f.Where()
		st := r.params[key]
		if st == nil || len(st.actors) < 2 && st.n < 5 {
			if inspect.IsPrivilegedKey(f.Name) && q.Method != "GET" {
				conf := .88
				if strings.Contains(f.Name, "[]") {
					conf = .5 // rows of data rather than the record that is being changed
				}
				add(bsig("profile.privileged-field", "mass-assignment", core.FamProfile, conf, key, "sensitive field that no other user sends"))
			}
			u := a.unknown[route]
			if u == nil && len(a.unknown) < 64 && r.others(a.key) >= 2 { // or nobody can say which names are usual here
				u = &guesses{first: map[string]int{}}
				a.unknown[route] = u
			}
			if u != nil && u.add(nameFamily(f.Name), a.reqs) {
				if n := u.count(); n >= 60 { // tools try hundreds; a large tracking script sends a few dozen
					add(bsig("profile.param-mining", "param-mining", core.FamProfile, min(.92, .76+.01*float64(n-60)), key, fmt.Sprintf("%d unknown parameter names", n)))
				}
			}
			continue
		}
		want, got := st.dominant(), kindOf(f)
		if st.n >= 30 && want != "" {
			p.Types[key] = want
		}
		if want != "" && got != want && got != "empty" && got != "null" && st.n >= 30 {
			switch {
			case got == "object" || got == "array":
				if want != "object" && want != "array" {
					add(bsig("profile.type-confusion", "nosqli", core.FamProfile, .7, key, want+" became "+got))
				}
			case (want == "int" || want == "uuid" || want == "bool") && got == "text":
				conf := .72
				if strings.HasSuffix(f.Name, "[]") {
					conf = .35 // lists of mixed values
				}
				conf = st.breaks(strings.TrimSpace(f.Norm.Text), network, p.Trusted, conf, now)
				add(bsig("profile.type-break", "sqli", core.FamProfile, conf, key, want+" became text: "+f.Norm.Lower))
			case (want == "int" || want == "uuid") && got != "float":
				add(bsig("profile.type-break", "sqli", core.FamProfile, .35, key, want+" became "+got))
			}
		}
		if (want == "word" || want == "") && got != "object" && got != "array" && st.closed() {
			v := strings.TrimSpace(f.Norm.Text)
			if conf := st.breaks(v, network, p.Trusted, st.strange(v), now); conf > 0 {
				add(bsig("profile.closed-list", "sqli", core.FamProfile, conf, key, fmt.Sprintf("one of %d fixed values became: %s", len(st.Values), f.Norm.Lower)))
			}
		}
		if want == "int" || want == "float" {
			v, err := strconv.ParseFloat(strings.TrimSpace(f.Norm.Text), 64)
			switch {
			case err != nil:
			case v < 0 && len(st.negative) < 3 && !st.sentNegative(network):
				conf := .4
				if reQuantity.MatchString(f.Name) {
					conf = .8
				}
				add(bsig("profile.negative", "price-tamper", core.FamProfile, conf, key, "negative value, always positive before"))
			case v > 0 && v < st.low.usual()/100 && st.n >= 30 && reQuantity.MatchString(f.Name):
				add(bsig("profile.tiny-amount", "price-tamper", core.FamProfile, .78, key, fmt.Sprintf("%g, the smallest so far is %g", v, st.low.usual())))
			case paging.MatchString(f.Name) && v >= 1000 && v > 10*max(st.high.usual(), 1):
				add(bsig("profile.page-size", "data-scrape", core.FamProfile, .8, key, fmt.Sprintf("%.0f, the normal maximum is %.0f", v, st.high.usual())))
			}
		}
	}
}

// reQuantity matches names of amounts, in English and Indonesian.
var reQuantity = regexp.MustCompile(`(?i)price|amount|qty|quantity|total|discount|balance|count|credit|fee|cost|stock|unit|points?|nominal|jumlah|harga|saldo`)
