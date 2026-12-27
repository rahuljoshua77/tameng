package behaviour

import (
	"fmt"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// identity is who owns what v opens. Sessions change at every login, so only an
// account is strong enough to accuse somebody of reading another's records.
// What the application itself reports beats what a token claims.
func (t *Tracker) identity(v *Visit) (who string, account bool) {
	if a := t.accounts[v.Session]; a != "" && v.Session != "" {
		return a, true
	}
	if v.Account != "" && len(t.accounts) == 0 {
		return v.Account, true
	}
	if v.Session != "" {
		return v.Session, false
	}
	return v.Client, false
}

// Link records which account a session belongs to.
func (t *Tracker) Link(session, account string) {
	if session == "" || account == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if c := t.sessions[session]; c != nil && c.shared() {
		delete(t.accounts, session) // the account of whoever came last, not of the next one
		return
	}
	if _, ok := t.accounts[session]; !ok && len(t.accounts) >= 200000 {
		for k := range t.accounts { // forget any one; it is reported again on its next request
			delete(t.accounts, k)
			break
		}
	}
	t.accounts[session] = account
}

// AccountOf returns the account a session belongs to, or "".
func (t *Tracker) AccountOf(session string) string {
	if session == "" {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.accounts[session]
}

// Permit lets the person behind a session open records of others until the
// given time, after an operator said that this is their job.
func (t *Tracker) Permit(session string, until time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if a := t.accounts[session]; a != "" {
		session = a
	}
	t.staff[session] = until
}

// Revoke ends a permission. It reports whether there was one.
func (t *Tracker) Revoke(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.staff[key]
	delete(t.staff, key)
	return ok
}

// Staff lists current permissions.
func (t *Tracker) Staff() map[string]time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[string]time.Time{}
	for k, until := range t.staff {
		if t.now().Before(until) {
			out[k] = until
		} else {
			delete(t.staff, k)
		}
	}
	return out
}

// LoadStaff restores permissions after a restart.
func (t *Tracker) LoadStaff(m map[string]time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, v := range m {
		t.staff[k] = v
	}
}

// judgeRecord compares who opens a record with who owns it.
func (t *Tracker) judgeRecord(a, addr *actor, v *Visit, rec *record, now time.Time, add func(core.Signal)) {
	r := t.routes[rec.route]
	if r == nil || v.Staff {
		return
	}
	s := r.shelves[rec.field]
	if s == nil {
		return
	}
	kind := s.kind(now)
	if kind == public {
		return
	}
	who, account := t.identity(v)
	certain := account || len(a.proven) > 0
	if !certain && len(addr.proven) >= 2 && t.neighbours(addr) < 2 {
		certain = true // somebody here logs in again, with another browser, for every record
	}
	where := "path:id"
	if rec.field != "" {
		where = rec.field
	}
	w, key := t.get(who), rec.key()
	obj := s.objects[rec.id]
	if obj != nil && obj.owner != who && !obj.shared && !s.unsure(obj, who) && kind == private {
		rec.foreign = true
		t.opens(s, w, key, now)
		a.foreign.add(key, 256)
		// Counted per client as well, so changing sessions does not reset it.
		n := max(len(w.foreign), len(a.foreign))
		if certain {
			n = max(n, len(a.proven), len(addr.proven))
		}
		c := []float64{.45, .78, .93}[min(n, 3)-1]
		ev := fmt.Sprintf("records of other accounts: %d", n)
		if !certain || account && !obj.account && len(a.proven) == 0 {
			// It may be the same person after logging in again.
			c, ev = min(.5, .18+.12*float64(n)), fmt.Sprintf("records from other sessions: %d, account not certain", n)
		}
		add(bsig("bola.foreign", "bola", core.FamBehaviour, c, where, ev))
	}
	// Whoever has gone through records of others gets no benefit of the doubt for
	// one that nobody has opened so far.
	if obj == nil && kind == private && len(w.foreign) >= 2 && certain {
		add(bsig("bola.foreign", "bola", core.FamBehaviour, .78, where, fmt.Sprintf("a record nobody has opened yet, after %d of other accounts", len(w.foreign))))
	}
	if obj == nil || obj.owner != who {
		shelf := rec.route + rec.field
		ids := w.ids[shelf]
		if ids == nil {
			ids = set{}
			w.ids[shelf] = ids
		}
		ids.add(rec.id, 1024)
		mean := float64(len(s.objects)) / float64(max(1, len(s.perSess)))
		if n, limit := float64(len(ids)), max(25, 4*mean); n > limit {
			add(bsig("bola.enumeration", "bola", core.FamBehaviour, min(.85, .6+.25*(n-limit)/limit), where, fmt.Sprintf("%.0f records of others, the average is %.1f per account", n, mean)))
		}
	}
}

// opens notes that somebody opened a record of another account. The second one
// casts doubt on what this account claimed itself.
func (t *Tracker) opens(s *shelf, who *actor, key string, now time.Time) {
	before := len(who.foreign)
	if who.foreign.add(key, 256); before < 2 && len(who.foreign) == 2 {
		t.objects -= s.disown(who.key, now.Add(-24*time.Hour))
	}
}

// Reveals reports how many records of others an account has opened, this visit
// included, when the application has just said whose session it is. Before that
// the first request of every new session is anonymous, and somebody who logs in
// again for each record would never be noticed in time. It returns 0 when the
// visit opens nothing of anybody else.
func (t *Tracker) Reveals(v *Visit) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	who, account := t.identity(v)
	if !account || v.Staff {
		return 0
	}
	if until, ok := t.staff[who]; ok && t.now().Before(until) {
		return 0
	}
	n := 0
	for _, rec := range v.records {
		r := t.routes[rec.route]
		if r == nil || r.shelves[rec.field] == nil {
			continue
		}
		s := r.shelves[rec.field]
		obj := s.objects[rec.id]
		if obj == nil || obj.owner == who || !obj.account || obj.shared || s.unsure(obj, who) || s.kind(t.now()) != private {
			continue
		}
		foreign := t.get(who).foreign
		n = len(foreign)
		if _, counted := foreign[rec.key()]; !counted {
			n++
		}
	}
	return n
}

// contest notes that somebody who owns records here opened one of another
// person and the application found nothing wrong with it. It returns the route
// when that was one too many to believe in a mistake.
func (t *Tracker) contest(v *Visit, trusted bool, now time.Time) (opened string) {
	who, account := t.identity(v)
	for _, rec := range v.records {
		r := t.routes[rec.route]
		if !rec.foreign || !trusted || !account || r == nil {
			continue
		}
		s := r.shelves[rec.field]
		if s == nil || s.kind(now) != private {
			continue
		}
		if _, back := s.back[who]; !back {
			continue
		}
		if s.contested[v.Address] = now; s.kind(now) != private {
			opened = rec.route
		}
	}
	return opened
}

// settleOwner corrects the record once the application has said whose session
// this is, which for a new session is only known after its first request.
func (t *Tracker) settleOwner(a, addr *actor, rec record, v *Visit) {
	who, account := t.identity(v)
	r := t.routes[rec.route]
	if !account || r == nil || v.Staff || r.shelves[rec.field] == nil {
		return
	}
	obj := r.shelves[rec.field].objects[rec.id]
	if obj == nil || obj.shared {
		return
	}
	key := rec.key()
	switch {
	case !obj.account: // first seen under a session that has since been replaced
		obj.owner, obj.account = who, true
		delete(a.foreign, key)
	case obj.owner == who:
		delete(a.foreign, key)
	default:
		a.proven.add(key, 256)
		addr.proven.add(key, 256)
		t.opens(r.shelves[rec.field], t.get(who), key, t.now())
	}
}

// unsure tells that an owner is only the first who came by. Somebody who
// collected records while Tameng was still learning would otherwise own them
// all, and the real owners would be refused.
func (s *shelf) unsure(obj *object, who string) bool {
	_, hoarder := s.hoarders[obj.owner]
	return obj.before == who || hoarder && obj.reads == 1
}

// disown forgets the records an account claimed lately. Whoever reads a record
// first counts as its owner. When that turns out to be somebody who goes
// through other people's records, the real owner must not be refused later.
func (s *shelf) disown(who string, since time.Time) (n int) {
	for id, obj := range s.objects {
		if obj.owner == who && !obj.shared && obj.since.After(since) {
			delete(s.objects, id)
			s.perSess[who]--
			n++
		}
	}
	if s.perSess[who] <= 0 {
		delete(s.perSess, who)
	}
	delete(s.back, who)
	return n
}

const (
	maxObjects    = 50_000  // of one shelf...
	maxAllObjects = 400_000 // ...and of all together
)

func (t *Tracker) learnOwner(a *actor, rec record, v *Visit) {
	r := t.routes[rec.route]
	if r == nil || rec.loose {
		return
	}
	s := r.shelf(rec.field)
	if s == nil {
		return
	}
	if v.Session == "" {
		s.anonymous++
		return
	}
	if v.Staff {
		return // staff open everybody's records; that must not make them look public
	}
	who, account := t.identity(v)
	obj := s.objects[rec.id]
	if obj == nil {
		w, key := t.get(who), rec.key()
		if len(s.objects) < maxObjects && t.objects < maxAllObjects && len(w.foreign) < 2 {
			s.objects[rec.id] = &object{owner: who, account: account, reads: 1, since: t.now()}
			t.objects++
			delete(w.foreign, key)
			delete(a.foreign, key)
			s.perSess[who]++
			mine, others := s.perSess[who], max(1, len(s.perSess)-1)
			if mine > max(25, 4*(len(s.objects)-mine)/others) {
				s.hoarders.add(who, 4096)
			}
		}
		return
	}
	if obj.owner != who && !obj.shared && s.unsure(obj, who) {
		if obj.before == who {
			obj.shared = true // both have a claim; protect neither against the other
			return
		}
		s.perSess[obj.owner]--
		s.perSess[who]++
		obj.before, obj.owner, obj.account, obj.since = obj.owner, who, account, t.now()
		return
	}
	if obj.reads++; obj.reads == 2 {
		s.reread++
	}
	if obj.owner == who {
		s.back.add(who, maxObjects)
	}
	if obj.owner != who && !obj.shared {
		obj.shared = true
		s.shared++
	}
}
