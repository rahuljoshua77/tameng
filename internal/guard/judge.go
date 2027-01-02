package guard

import (
	"cmp"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/notify"
	"github.com/rahuljoshua77/tameng/internal/protect"
)

type judgement struct {
	visit    *behaviour.Visit
	pre      behaviour.Pre
	signals  []core.Signal
	decision decide.Decision
	failed   bool

	elsewhere bool // a page of another site made the browser send the request
}

// strictly is what a fragment of an attack counts in app.strict_paths: enough to
// refuse the request, not enough to block the visitor.
const strictly = .8

// judge gathers evidence. A bug in a detector must not take the site down, so a
// panic is caught, counted and the request is let through.
func (g *Guard) judge(r *http.Request, st *state, body []byte, truncated, exempt bool) (j judgement) {
	var v *behaviour.Visit
	defer func() {
		if e := recover(); e != nil {
			g.Count.Failures.Add(1)
			slog.Error("inspection failed, request forwarded", "ref", st.ref, "error", fmt.Sprint(e))
			j = judgement{failed: true, visit: v, decision: decide.Decision{Action: decide.Allow}}
		}
	}()
	if st.set.capture.on {
		st.req, st.prefix, st.partial = r, body, truncated
	}
	opt, on := st.set.app, st.set.on
	opt.TrustedPeer = st.peerTrusted
	q := inspect.Read(r, body, truncated, opt)
	defer q.Done()
	st.path = q.Path
	// Nobody is counted against a limit who is let in by the operator, or whose address may be forged.
	client, address := st.who.Client, st.who.Address
	if exempt || st.hearsay {
		client, address = "", ""
	}
	sigs := opt.Except(q.Path, slices.Concat(inspect.Signatures(q), inspect.Protocol(q, opt), g.known.Load().AttacksBy(q, g.rates, client, address)))
	if s, decoy, ok := g.canaryUsed(q, r); ok && on.On(s.Rule, s.Method) {
		sigs, st.decoy = append(sigs, s), decoy
	}
	if st.set.trap(q.Path) && st.crawler <= 0 {
		sigs = append(sigs, core.Signal{Rule: "decoy.path", Method: "canary-use", Family: core.FamDecoy, Confidence: .85, Where: "path:", Evidence: "an address that is only hidden in the site and leads nowhere"})
	}
	if st.disputed != "" {
		sigs = append(sigs, core.Signal{Rule: "header.disputed", Method: "path-variant", Family: core.FamProtocol, Confidence: .8, Where: "header:X-Original-URI", Evidence: core.Evidence("a second address for the same request: " + st.disputed)})
	}

	if st.robot {
		sigs = append(sigs, core.Signal{Rule: "tool.steered", Method: "scanner-tooling", Family: core.FamProtocol, Confidence: .6, Where: "actor", Evidence: "the browser says that a program steers it"})
	}
	if below(r, opt.StrictPaths) {
		sigs = append(sigs, opt.Except(q.Path, inspect.Fragments(q))...)
		for i := range sigs {
			// Rules that the operator has set to record only stay that way.
			if s := &sigs[i]; s.Family == core.FamSignature && s.Confidence >= decide.ObserveAt && s.Confidence < strictly && !strings.HasPrefix(s.Rule, "known.") {
				s.Confidence = strictly
			}
		}
	}
	sigs = on.Keep(sigs) // before the behaviour is asked, which counts what a visitor has tried

	v = &behaviour.Visit{Client: st.who.Client, Address: st.who.Address, Session: st.who.Session, Token: st.token, Req: q, Staff: exempt, Account: g.subject(r, st.set.sessions), Print: st.print, Net: st.net}
	if st.hearsay {
		v.Client, v.Address = "knock "+v.Client, "knock "+v.Address // must not count against the real owner of the address
	}
	if !st.peerTrusted {
		v.XFF = g.priv.Pseudonym("x", r.Header.Get("X-Forwarded-For"))
	}
	door := st.login || (q.Method == http.MethodPost || q.Method == http.MethodPut) && g.brain.Track.IsLogin(q.Path)
	if l, ok := readLogin(q, r, door, len(body)); ok {
		g.Count.Logins.Add(1)
		g.noteLogin(v, l)
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions && len(body) > 0 {
		v.BodyKey = g.priv.Pseudonym("b", r.Method+q.Path+string(body))
	}
	v.Probes, v.Oddities = probes(sigs, core.FamSignature), probes(sigs, core.FamProtocol)
	pre := g.brain.Track.Before(v)
	for _, s := range pre.Signals {
		if exempt && (s.Family == core.FamBehaviour || s.Family == core.FamProfile) {
			continue
		}
		if s.Method == "content-discovery" && (st.crawler > 0 || st.passed && s.Rule == "scan.swarm") {
			continue // a search engine follows every link, also the dead ones
		}
		sigs = append(sigs, s)
	}
	if st.listed && !exempt && !pre.Trusted {
		// Never enough to disturb anybody: thousands of customers of one mobile
		// carrier may share an address with the visitor who got it listed.
		sigs = append(sigs, core.Signal{Rule: "intel.listed", Method: "scanner-tooling", Family: core.FamBehaviour, Confidence: .3, Where: "address", Evidence: "on a list of suspicious addresses"})
	}
	if st.crawler < 0 {
		sigs = append(sigs, core.Signal{Rule: "tool.false-crawler", Method: "scanner-tooling", Family: core.FamProtocol, Confidence: .82, Where: "header:User-Agent", Evidence: "claims to be a search engine, but the address belongs to somebody else"})
	}
	boost, suspected, history := g.brain.Known(st.who.Client, st.who.Session, st.who.Address, g.brain.Track.Shared)
	if suspected {
		sigs = append(sigs, boost)
	}
	if !exempt {
		pre.Risk = max(pre.Risk, history)
	}
	sigs = on.Keep(sigs) // and what was added since
	rules := g.brain.Trust.At(pre.Route, pre.Trusted)
	base := decide.Fuse(sigs, pre.Risk, rules)
	// A patch for the type of a field says the same as the profile it was made
	// from. If that counted as a second opinion, no visitor could ever undo it.
	others := slices.DeleteFunc(slices.Clone(sigs), func(s core.Signal) bool { return s.Rule == "profile.type-break" })
	suspicious := decide.Fuse(others, pre.Risk, rules).Score >= decide.ObserveAt
	if on.Module(protect.Patches) {
		patched, undone := g.brain.Patches.Evaluate(pre.Route, st.who.Client, st.who.Address, pre.Trusted, suspicious, q)
		for _, p := range undone {
			g.log.Add(journal.Entry{Event: "patch", Route: p.Route, Note: p.ID + " undone automatically: " + p.Note})
		}
		if len(patched) > 0 {
			sigs = append(sigs, patched...)
			base = decide.Fuse(sigs, pre.Risk, rules)
		}
	}
	if pre.Slow && !exempt && on.On("rate.burst", "rate-burst") && (base.Action == decide.Allow || base.Action == decide.Observe) {
		base.Action, base.Why = decide.Slow, "too many requests at once"
	}
	// The page of another site can make a browser send anything to this one. The
	// request is refused, but the person in front of the browser may not know about
	// it. An attacker who claims the same gains only that a first proof refuses the
	// request instead of blocking at once.
	other := r.Header.Get("Sec-Fetch-Site") == "cross-site"
	if other && base.Action == decide.Block {
		base.Action, base.Why = decide.Deny, base.Why+", sent by a page of another site"
	}
	base.Excused = base.Excused || other && pre.Trusted
	if st.hearsay && base.Action != decide.Allow {
		base.Action = decide.Observe
	}
	return judgement{visit: v, pre: pre, signals: sigs, decision: base, elsewhere: other}
}

// program is the name of the program that a User-Agent begins with. Browsers and
// whatever pretends to be one are all the same.
func program(ua string) string {
	name, _, _ := strings.Cut(strings.TrimSpace(ua), "/")
	name, _, _ = strings.Cut(name, " ")
	switch {
	case name == "":
		return "(no name)"
	case name == "Mozilla":
		return "browser"
	case len(name) > 40:
		return core.Redact(strings.ToValidUTF8(name[:40], ""))
	}
	return core.Redact(name)
}

// probes names the rules of a family that a request touched, strongest first. A
// cookie does not count, because the browser repeats it without being asked.
func probes(sigs []core.Signal, fam core.Family) (out []string) {
	sigs = slices.DeleteFunc(slices.Clone(sigs), func(s core.Signal) bool {
		return s.Confidence < decide.ObserveAt || s.Family != fam || strings.HasPrefix(s.Where, "cookie:")
	})
	slices.SortStableFunc(sigs, func(a, b core.Signal) int { return cmp.Compare(b.Confidence, a.Confidence) })
	for _, s := range sigs {
		out = append(out, s.Rule)
	}
	return out
}

func (g *Guard) finish(st *state, j judgement, refused bool) {
	defer func() {
		if e := recover(); e != nil {
			g.Count.Failures.Add(1)
			slog.Error("bookkeeping failed", "ref", st.ref, "error", fmt.Sprint(e))
		}
	}()
	if st.tee != nil && len(st.respSignals) == 0 {
		g.leaks(st, st.tee.buf.Bytes(), st.encoding)
	}
	if j.failed {
		if j.visit != nil {
			_ = g.brain.Track.After(j.visit, j.pre.Route, behaviour.Outcome{Status: st.status, Denied: true})
		}
		return
	}
	if st.who.Session != "" {
		g.Count.Sessions.Add(1)
		if j.visit.Account != "" || g.brain.Track.AccountOf(st.who.Session) != "" {
			g.Count.Identified.Add(1)
		}
	}
	d, sigs := j.decision, j.signals
	if len(st.respSignals) > 0 {
		sigs = append(sigs, st.respSignals...)
		d = decide.Fuse(sigs, j.pre.Risk, g.brain.Trust.At(j.pre.Route, j.pre.Trusted))
		// The response alone cannot condemn the visitor who received it.
		if j.decision.Score < decide.ObserveAt && d.Action != decide.Allow {
			d.Action = decide.Observe
		}
	}
	doubted := j.decision.Action == decide.Deny || j.decision.Action == decide.Block
	out := behaviour.Outcome{Status: st.status, Score: j.decision.Fresh, Denied: refused, Excused: doubted && j.decision.Excused, Location: st.location, HTML: st.html, Declined: st.declined}
	if st.own {
		out.Status = 0
	}
	// Being too fast is no attack. The limit of a rule refuses the request, and
	// nothing of it is held against the visitor, unless the rule itself blocks.
	hasty := j.decision.Action == decide.Deny && tooMany(j.signals) > 0
	out.Hasty = hasty && refused
	if doubted && !j.elsewhere && !hasty {
		out.Field = refusedField(j.signals)
	}
	if j.visit.User != "" && st.status == http.StatusOK {
		if st.tee != nil {
			st.answer = st.tee.buf.Bytes()
		}
		out.Refusal = refusal(gunzip(st.answer, st.encoding), st.html)
	}
	learned := g.brain.Track.After(j.visit, j.pre.Route, out)
	if learned.Unguarded != "" {
		g.Expose("without login "+learned.Unguarded, learned.Unguarded, "This function has answered somebody who was not logged in. Everybody before was. If it is not meant for the public, a check is missing.")
	}
	g.openInternal(st, j, refused)
	if learned.Opened != "" {
		text := "Several people open each other's records on " + learned.Opened + ", so Tameng no longer refuses that and only stops whoever collects them in bulk. If these records belong to one person each, somebody is reading what is not theirs."
		slog.Warn("records are no longer taken for private", "route", learned.Opened)
		g.log.Add(journal.Entry{Event: "system", Route: learned.Opened, Note: "records of this route are no longer taken for private"})
		g.brain.Notify.Add(notify.Event{Event: "records_shared", Text: text, Routes: []string{learned.Opened}})
	}
	if !j.elsewhere { // or the page of another site could make a rule look wrong
		g.limits(g.brain.Trust.See(st.who.Address, j.pre.Route, j.pre.Trusted, j.signals))
	}
	if g.OnSeen != nil {
		g.OnSeen(g.seen(st, j, d, sigs, refused))
	}
	if d.Action == decide.Allow {
		return
	}
	personal, shared := g.personal(st, j.visit), st.exempt || g.brain.Track.Shared(st.who.Address)
	id := g.brain.Record(brain.Report{Account: g.brain.Track.AccountOf(st.who.Session), Personal: personal, Shared: shared || st.hearsay, Program: program(j.visit.Req.Header.Get("User-Agent")), Decoy: st.decoy, Ref: st.ref, Who: st.who, Route: j.pre.Route, Status: st.status, Signals: sigs, Decision: d,
		Refused: refused || st.withheld, Leaked: st.leaked, Withheld: st.withheld, Baited: st.baited, Trusted: j.pre.Trusted, Types: j.pre.Types})

	e := Event{Time: g.now(), Ref: st.ref, Client: st.who.Client, Route: j.pre.Route, Action: string(d.Action), Method: d.Method, Incident: id, Status: st.status, Score: d.Score, Refused: refused || st.withheld}
	if rules := ruleNames(sigs); len(rules) > 0 {
		e.Rule = rules[0]
	}
	g.Series.event(e)

	block, who := j.decision.Action == decide.Block, st.who
	if !personal {
		who.Session = ""
	}
	if shared {
		who.Address = "" // many people use it: block clients one by one only
	} else if who.Seen {
		who.Client = who.Address // a log does not tell enough to recognise a browser
	}
	if why, ok := cause(sigs); ok && !hasty && !learned.Excused && j.decision.Action == decide.Deny {
		own, all := g.brain.Enforce.Denied(who, why)
		if own || all {
			block, d.Why = true, "refused again and again"
		}
		if all {
			who.Client, who.Session, d.Why = who.Address, "", "several clients at this address were refused again and again"
		}
	}
	if block && g.brain.Enforce.Check(who.Client) == nil {
		added := g.brain.Enforce.Add(who, decide.BlockEntry{Method: d.Method, Reason: d.Why, Incident: id, Ref: st.ref, Rules: ruleNames(sigs), Sealed: g.sealed(who, st.ip)})
		g.brain.Track.Cool(st.who.Client, st.who.Session)
		g.Changed()
		if g.OnBlock != nil {
			ip, _ := netip.ParseAddr(st.ip)
			g.OnBlock(ip, added)
		}
	}
	ev := make([]string, 0, len(sigs))
	for _, s := range sigs {
		ev = append(ev, s.Rule+" @ "+s.Where+": "+s.Evidence)
	}
	entry := journal.Entry{Ref: st.ref, Event: "request", Client: st.who.Client, Session: st.who.Session, Route: j.pre.Route, Status: st.status,
		Action: string(d.Action), Enforced: refused || st.withheld, Observed: !st.set.enforce && d.Action != decide.Observe, Score: d.Score, Method: d.Method, Rules: ruleNames(sigs), Incident: id, Evidence: g.priv.Seal(strings.Join(ev, "\n"))}
	if text := g.captured(st); st.set.capture.plain {
		entry.Readable = text
	} else {
		entry.Capture = g.priv.Seal(text)
	}
	g.log.Add(entry)
}

// limits tells the operator about rules that hit many established visitors.
func (g *Guard) limits(list []decide.Limit) {
	for _, l := range list {
		place := cmp.Or(l.Place, "the whole site")
		text := fmt.Sprintf("Rule %s hit established visitors from %d networks within an hour, on %s. Check whether they are right.", l.Rule, l.Networks, place)
		if l.Refuses {
			text += " Tameng still refuses such requests, but blocks no established visitor for them. If they are harmless, add an exception."
		} else {
			text += " Until then the rule alone no longer refuses an established visitor there."
		}
		slog.Warn("a rule hits many established visitors", "rule", l.Rule, "place", place, "networks", l.Networks)
		g.log.Add(journal.Entry{Event: "system", Rules: []string{l.Rule}, Note: "rule limited on " + place})
		g.brain.Notify.Add(notify.Event{Event: "rule_limited", Rule: l.Rule, Text: text})
	}
}

func (g *Guard) seen(st *state, j judgement, d decide.Decision, sigs []core.Signal, refused bool) Seen {
	q := j.visit.Req
	s := Seen{Time: g.now(), IP: st.ip, Method: q.Method, Host: st.host, Path: q.Path, Agent: q.Header.Get("User-Agent"), Status: st.status, Decision: "allow", Reference: st.ref}
	if d.Action == decide.Allow {
		return s
	}
	if s.Decision = "observe"; refused || st.withheld {
		s.Decision = "refuse"
	}
	s.Attack, s.Confidence = d.Method, d.Score
	top := 0.0
	for _, x := range sigs {
		if x.Confidence > top {
			top, s.Rule, s.Evidence = x.Confidence, x.Rule, x.Where+": "+x.Evidence
		}
	}
	return s
}

// cause names what a refusal rests on when it lies in the content of the request.
// How a visitor behaves has no name: there every refusal counts. A cookie does
// not count, because the browser sends it without being asked.
func cause(sigs []core.Signal) (c decide.Cause, counts bool) {
	var top core.Signal
	for _, s := range sigs {
		if s.Confidence > top.Confidence {
			top = s
		}
	}
	if top.Family != core.FamSignature && top.Family != core.FamProtocol {
		return decide.Cause{Brief: top.Method == "credential-attack" || top.Method == "rate-burst" || top.Method == "race"}, true
	}
	where, _, _ := strings.Cut(top.Where, " (")
	return decide.Cause{Name: top.Rule + " " + where}, !strings.HasPrefix(where, "cookie:")
}

// refusedField names the field whose content speaks most against a request.
func refusedField(sigs []core.Signal) string {
	var top core.Signal
	for _, s := range sigs {
		if s.Confidence > top.Confidence && strings.Contains(s.Where, ":") && s.Family != core.FamResponse && !strings.HasPrefix(s.Where, "cookie:") {
			top = s
		}
	}
	return top.Where
}

func ruleNames(sigs []core.Signal) []string {
	out := []string{}
	for _, s := range sigs {
		if s.Confidence >= decide.ObserveAt {
			out = append(out, s.Rule)
		}
	}
	return out
}
