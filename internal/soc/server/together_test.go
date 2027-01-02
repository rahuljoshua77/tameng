package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// atOnce runs requests at the same moment and returns their status.
func atOnce(f ...func() int) []int {
	out := make([]int, len(f))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range f {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; out[i] = f[i]() }()
	}
	close(start)
	wg.Wait()
	return out
}

func accepted(l []int) (n int) {
	for _, c := range l {
		if c/100 == 2 {
			n++
		}
	}
	return n
}

// TestDecideAtOnce: two approvals, approval and refusal, two withdrawals.
func TestDecideAtOnce(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	bg := context.Background()
	a, b := &caller{x: x, role: "admin"}, &caller{x: x, role: "responder"}
	propose := func(i int) int64 {
		code, out := a.call("POST", "/actions", fmt.Sprintf(`{"kind":"block_ip","target":"203.0.113.%d","minutes":5,"reason":"x"}`, i))
		if code/100 != 2 {
			t.Fatal(code, out)
		}
		var z store.Action
		_ = json.Unmarshal([]byte(out), &z)
		return z.ID
	}
	req := func(c *caller, id int64, what string) func() int {
		return func() int {
			body := ""
			if what == "reject" {
				body = `{"reason":"x"}`
			}
			code, _ := c.call("POST", fmt.Sprintf("/actions/%d/%s", id, what), body)
			return code
		}
	}
	const rounds = 40
	twice, other := 0, map[string]int{}
	for i := range rounds {
		id := propose(1 + i)
		r := atOnce(req(a, id, "approve"), req(b, id, "approve"))
		if accepted(r) != 1 {
			twice++
			t.Errorf("two approvals of %d: %v", id, r)
		}
		id = propose(100 + i)
		r = atOnce(req(a, id, "approve"), req(b, id, "reject"))
		if accepted(r) != 1 {
			t.Errorf("approval and refusal of %d: %v", id, r)
		}
		other[fmt.Sprint(r)]++
		if r[1]/100 == 2 { // refused: must never get to the enforcers
			time.Sleep(5 * time.Millisecond)
			if z, _ := x.s.st.Action(bg, id); z.Status != "rejected" {
				t.Errorf("refused, but %s", z.Status)
			}
		}
	}
	if n := len(x.audited("action.approved")) + len(x.audited("action.rejected")); n != 2*rounds {
		t.Errorf("%d audit entries for %d decisions", n, 2*rounds)
	}
	x.until("everything done", func() bool {
		l, _, _ := x.s.st.Actions(bg, store.ActionFilter{Status: "queued,running"}, store.Page{})
		return len(l) == 0
	})
	done, n, _ := x.s.st.Actions(bg, store.ActionFilter{Status: "done"}, store.Page{Limit: 500})
	_, active, _ := x.s.st.Decisions(bg, false, "", store.Page{})
	if n != active {
		t.Errorf("%d measures are done, %d decisions are active", n, active)
	}
	for _, z := range done[:20] {
		if r := atOnce(req(a, z.ID, "undo"), req(b, z.ID, "undo")); accepted(r) != 1 {
			t.Errorf("two withdrawals: %v", r)
		}
	}
	t.Logf("%d rounds, approval and refusal: %v, done %d", rounds, other, n)

	// The withdrawal of a proposal is refused, but does it have an effect?
	code, out := a.call("POST", "/actions", `{"kind":"block_ip","target":"198.51.100.200","minutes":60,"reason":"first","now":true}`)
	if code/100 != 2 {
		t.Fatal(code, out)
	}
	active1 := func() bool { _, n, _ := x.s.st.Decisions(bg, false, "198.51.100.200", store.Page{}); return n == 1 }
	x.until("block", active1)
	code, out = a.call("POST", "/actions", `{"kind":"block_ip","target":"198.51.100.200","minutes":5,"reason":"second"}`)
	var z store.Action
	_ = json.Unmarshal([]byte(out), &z)
	code, out = b.call("POST", fmt.Sprintf("/actions/%d/undo", z.ID), "")
	if code == 409 && !active1() {
		t.Errorf("undo of a proposal: %d %s, but the block of another measure is gone; audit entries: %d", code, out, len(x.audited("action.undone"))-20)
	}
}

// TestLastAdmin: two administrators take the role from each other.
func TestLastAdmin(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	bg := context.Background()
	us, _ := x.s.st.Users(bg)
	first := us[0].ID
	for i := range 20 {
		a, b := x.userAs(fmt.Sprintf("a%d", i), "admin", false), x.userAs(fmt.Sprintf("b%d", i), "admin", false)
		if i == 0 {
			if err := x.s.st.SetUser(bg, first, new("viewer"), nil); err != nil {
				t.Fatal(err)
			}
		} else { // those of the round before
			us, _ = x.s.st.Users(bg)
			for _, u := range us {
				if u.ID != a && u.ID != b && u.Role == "admin" {
					if err := x.s.st.SetUser(bg, u.ID, new("viewer"), nil); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		ta, tb := x.sessionOf(a, nil), x.sessionOf(b, nil)
		one := func(tok string, id int64) func() int {
			return func() int {
				c, _, _ := x.raw("PUT", fmt.Sprintf("/api/v1/users/%d", id), `{"role":"viewer"}`, withCookie(tok))
				return c
			}
		}
		r := atOnce(one(ta, b), one(tb, a))
		n := 0
		us, _ = x.s.st.Users(bg)
		for _, u := range us {
			if u.Role == "admin" && !u.Disabled {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("round %d: %v, %d administrators", i, r, n)
		}
	}
}

// TestOldForms: two people have the same form open.
func TestOldForms(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	bg := context.Background()
	a, b := &caller{x: x, role: "admin"}, &caller{x: x, role: "admin"}
	must := func(c *caller, m, p, body string) string {
		t.Helper()
		code, out := c.call(m, p, body)
		if code/100 != 2 {
			t.Fatalf("%s %s: %d %s", m, p, code, out)
		}
		return out
	}
	// A user: one locks out, the other one changes the role in an older form.
	u := x.userAs("somebody", "viewer", false)
	must(a, "PUT", fmt.Sprintf("/users/%d", u), `{"disabled":true}`)
	must(b, "PUT", fmt.Sprintf("/users/%d", u), `{"role":"analyst"}`)
	if z, _ := x.s.st.User(bg, u); !z.Disabled {
		t.Errorf("user: locked out by one, and let in again by the older form of the other, without a hint")
	}
	// Settings.
	var s map[string]any
	_ = json.Unmarshal([]byte(must(a, "GET", "/system/settings", "")), &s)
	delete(s, "automatic_response_paused")
	with := func(k string, v any) string {
		c := map[string]any{}
		for n, o := range s {
			c[n] = o
		}
		c[k] = v
		z, _ := json.Marshal(c)
		return string(z)
	}
	t.Logf("settings: %v", s)
	must(a, "PUT", "/system/settings", with("audit_days", 700))
	if code, out := b.call("PUT", "/system/settings", with("event_days", 20)); code != 409 {
		t.Errorf("settings: an older form was accepted: %d %s", code, out)
	}
	now := must(a, "GET", "/system/settings", "")
	if !strings.Contains(now, `"audit_days":700`) {
		t.Errorf("settings: the change of the first one is gone: %s", now)
	}
	// A rule.
	src := func(title string, version int) string {
		return fmt.Sprintf(`{"version":%d,"source":%s}`, version, quote(strings.Replace(ownRule, "Invented rule", title, 1)))
	}
	must(a, "POST", "/rules", src("Version one", 0))
	r := atOnce(func() int { c, _ := a.call("POST", "/rules", src("Change of A", 1)); return c }, func() int { c, _ := b.call("POST", "/rules", src("Change of B", 1)); return c })
	if v, _ := x.s.st.RuleVersions(bg, "review-own-rule"); accepted(r) != 1 || len(v) != 2 {
		t.Errorf("rule: %v, %d versions", r, len(v))
	}
	// A policy.
	pol := func(id int, min int, on bool, revision string) string {
		return fmt.Sprintf(`{"revision":%q,"id":%d,"name":"p","mode":"propose","enabled":%v,"spec":{"action":"block_ip","min_level":"high","minutes":%d,"max_per_hour":5}}`, revision, id, on, min)
	}
	var pid struct{ ID int }
	_ = json.Unmarshal([]byte(must(a, "POST", "/policies", pol(0, 60, true, ""))), &pid)
	seen := ""
	ps, _ := x.s.st.Policies(bg)
	for _, p := range ps {
		if int(p.ID) == pid.ID {
			seen = p.Revision
		}
	}
	must(a, "POST", "/policies", pol(pid.ID, 60, false, seen))
	if code, out := b.call("POST", "/policies", pol(pid.ID, 30, true, seen)); code != 409 {
		t.Errorf("policy: an older form was accepted: %d %s", code, out)
	}
	ps, _ = x.s.st.Policies(bg)
	for _, p := range ps {
		if int(p.ID) == pid.ID && p.Enabled {
			t.Errorf("policy: switched off by one, and on again by the older form of the other")
		}
	}
}

// TestAuditOrder: does the last entry of the audit log say what holds?
func TestAuditOrder(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	bg := context.Background()
	id := x.oneIncident(t)
	u := x.userAs("target", "viewer", false)
	wrong, lost, fields := 0, 0, 0
	const rounds = 120
	for i := range rounds {
		_, k1 := x.keyAs("admin", time.Now().Add(time.Hour))
		_, k2 := x.keyAs("admin", time.Now().Add(time.Hour))
		put := func(k, role string) func() int {
			return func() int {
				c, _, _ := x.raw("PUT", fmt.Sprintf("/api/v1/users/%d", u), `{"role":"`+role+`"}`, withToken(k))
				return c
			}
		}
		if r := atOnce(put(k1, "analyst"), put(k2, "responder")); accepted(r) != 2 {
			t.Fatal(r)
		}
		l, _, _ := x.s.st.AuditLog(bg, "", "user.changed", "", store.Page{Limit: 1})
		if z, _ := x.s.st.User(bg, u); l[0].Detail != "role "+z.Role {
			wrong++
		}
		// Different fields of one incident must both survive.
		lv := 1 + i%4
		patch := func(k, b string) func() int {
			return func() int {
				c, _, _ := x.raw("PATCH", fmt.Sprintf("/api/v1/incidents/%d", id), b, withToken(k))
				return c
			}
		}
		esc := i%2 == 0
		atOnce(patch(k1, fmt.Sprintf(`{"level":%d}`, lv)), patch(k2, fmt.Sprintf(`{"escalated":%v}`, esc)))
		if z, _ := x.s.st.Incident(bg, id); z.Level != lv || z.Escalated != esc {
			fields++
		}
	}
	if n := len(x.audited("user.changed")); n != 2*rounds {
		lost = 2*rounds - n
	}
	t.Logf("%d rounds: last entry differs from the state in %d, entries missing %d, lost fields of an incident %d", rounds, wrong, lost, fields)
	if wrong > 0 {
		t.Errorf("in %d of %d rounds the newest audit entry names the role that does not hold", wrong, rounds)
	}
}

// TestChangeWithoutAudit: the client goes away between the change and its
// entry, while the pipeline keeps the only writer busy.
func TestChangeWithoutAudit(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	bg, end := context.WithCancel(context.Background())
	u := x.userAs("target", "viewer", false)
	_, k := x.keyAs("admin", time.Now().Add(time.Hour))
	var wg sync.WaitGroup
	for range 4 { // stands for the workers that store events, alerts and counters
		wg.Add(1)
		go func() {
			defer wg.Done()
			for bg.Err() == nil {
				_ = x.s.st.WithCase(bg, func(*store.Case) error { time.Sleep(15 * time.Millisecond); return nil })
			}
		}()
	}
	n, without := 30, 0
	for i := range n {
		role := []string{"analyst", "responder"}[i%2]
		before := len(x.audited("user.changed"))
		ctx, cancel := context.WithCancel(context.Background())
		r, _ := http.NewRequestWithContext(ctx, "PUT", fmt.Sprintf("%s/api/v1/users/%d", x.url, u), strings.NewReader(`{"role":"`+role+`"}`))
		withToken(k)(r)
		done := make(chan struct{})
		go func() {
			if res, err := http.DefaultTransport.RoundTrip(r); err == nil {
				res.Body.Close()
			}
			close(done)
		}()
		for range 2000 {
			if z, _ := x.s.st.User(context.Background(), u); z.Role == role {
				break
			}
			time.Sleep(200 * time.Microsecond)
		}
		cancel()
		<-done
		if z, _ := x.s.st.User(context.Background(), u); z.Role == role && !x.within(5*time.Second, func() bool { return len(x.audited("user.changed")) > before }) {
			without++
		}
	}
	end()
	wg.Wait()
	t.Logf("%d changes of a role with a client that goes away: %d without an audit entry", n, without)
	if without > 0 {
		t.Errorf("%d of %d changes are not in the audit log", without, n)
	}
}

// TestNoChangeWithoutEntry: while the audit log takes no entry, no change may
// stay either. So both are one transaction, and the log has the order of the
// changes, which TestAuditOrder can only see when two requests happen to meet.
func TestNoChangeWithoutEntry(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	bg, hour := context.Background(), time.Now().Add(time.Hour)
	ad := &caller{x: x, role: "admin"}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(x.s.st.Dir(), "tameng.db")+"?_pragma=busy_timeout(10000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	do := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(q string) {
		t.Helper()
		_, err := db.Exec(q)
		do(err)
	}
	state := func(q string) string {
		t.Helper()
		var v any
		if err := db.QueryRow(q).Scan(&v); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return fmt.Sprint(v)
	}

	user := fmt.Sprintf("/users/%d", x.userAs("target", "viewer", false))
	us, err := x.s.st.UserByName(bg, "target")
	do(err)
	do(x.s.st.SetTOTP(bg, us.ID, []byte("sealed")))
	incident := fmt.Sprintf("/incidents/%d", x.oneIncident(t))
	agent, _ := x.agentAs("review-1")
	do(x.s.st.ReportVulnerabilities(bg, agent, "review-1", []store.Vulnerability{{Package: "invented", Version: "1", CVE: "CVE-2099-0001", Urgency: 1}}, false, time.Now()))
	// Decided, and seen just now: the server leaves it alone, also when it removes what is old.
	exec(fmt.Sprintf(`INSERT INTO sources (id, agent, first_seen, last_seen, silence) VALUES ('http:review', '', %[1]d, %[1]d, -1)`, time.Now().UnixMilli()))
	token := store.Token("tme_")
	do(x.s.st.AddEnrollment(bg, "review", store.Hash(token), "review", hour, 1)) // number 2, after the one of the agent

	const (
		roleOf    = `SELECT role FROM users WHERE name = 'target'`
		block     = `{"kind":"block_ip","target":"203.0.113.%d","minutes":5,"reason":"x"}`
		blocks    = `SELECT group_concat(status) FROM actions WHERE target = '203.0.113.%d'`
		policy    = `"mode":"propose","enabled":true,"spec":{"action":"block_ip","min_level":"high","minutes":60,"max_per_hour":5}}`
		channel   = `"kind":"webhook","url":"https://hooks.example.com/review","min_level":"high","enabled":false}`
		feed      = `"kind":"plain","url":"https://feeds.example.com/review","enabled":false,"every_seconds":3600,"confidence":50,"lifetime_seconds":7200}`
		key       = `SELECT count(*) FROM api_keys WHERE name = 'review-key' AND revoked IS NULL`
		decoder   = "name: review-dec\npattern: '^(?P<message>.*)$'\nsample: a line\n"
		names     = `SELECT group_concat(name) FROM `
		count     = `SELECT count(*) FROM `
		accepted  = `SELECT accepted_until FROM vulnerabilities`
		uses      = `SELECT sum(uses_left) FROM enrollments`
		important = `SELECT sum(criticality) FROM assets WHERE name = 'db-1'`
	)
	last := int64(0) // the number of what was made last; {id} stands for it
	for _, s := range []struct{ method, path, body, action, state string }{
		{"PUT", user, `{"role":"analyst"}`, "user.changed", roleOf},
		{"POST", user + "/password", "", "password.reset", `SELECT password FROM users WHERE name = 'target'`},
		{"DELETE", user + "/totp", "", "second_factor.reset", `SELECT length(coalesce(totp, '')) FROM users WHERE name = 'target'`},
		{"POST", "/users", `{"name":"another","role":"viewer"}`, "user.created", count + `users`},
		{"DELETE", "/users/{id}", "", "user.removed", count + `users`},
		{"POST", "/keys", `{"name":"review-key","role":"viewer","days":1}`, "key.created", key},
		{"DELETE", "/keys/{id}", "", "key.revoked", key},
		{"PATCH", incident, `{"level":1}`, "incident.changed", `SELECT level FROM incidents ORDER BY id LIMIT 1`},
		{"PUT", "/rules/aws-logging-stopped/enabled", `{"on":false}`, "rule.enabled", `SELECT enabled FROM rules WHERE id = 'aws-logging-stopped'`},
		{"POST", "/rules", `{"source":` + quote(ownRule) + `}`, "rule.saved", count + `rules`},
		{"POST", "/exceptions", `{"rule":"review-own-rule","match":{"user.name":"x"},"reason":"x"}`, "exception.added", count + `exceptions`},
		{"DELETE", "/exceptions/{id}", "", "exception.removed", count + `exceptions`},
		{"DELETE", "/rules/review-own-rule", "", "rule.removed", count + `rules`},
		{"POST", "/decoders", `{"enabled":true,"source":` + quote(decoder) + `}`, "decoder.saved", names + `decoders`},
		{"DELETE", "/decoders/review-dec", "", "decoder.removed", names + `decoders`},
		{"POST", "/actions", fmt.Sprintf(block, 9), "action.proposed", fmt.Sprintf(blocks, 9)},
		{"POST", "/actions/{id}/reject", `{"reason":"x"}`, "action.rejected", fmt.Sprintf(blocks, 9)},
		{"POST", "/actions", fmt.Sprintf(block, 10), "action.proposed", fmt.Sprintf(blocks, 10)},
		{"POST", "/actions/{id}/approve", "", "action.approved", fmt.Sprintf(blocks, 10)},
		{"POST", "/actions/{id}/undo", "", "action.undone", fmt.Sprintf(blocks, 10)},
		{"POST", "/allowlist", `{"kind":"user","value":"svc-backup","reason":"x"}`, "allowlist.added", count + `allowlist`},
		{"DELETE", "/allowlist/{id}", "", "allowlist.removed", count + `allowlist`},
		{"POST", "/policies", `{"name":"p",` + policy, "policy.saved", names + `policies`},
		{"POST", "/policies", `{"id":{id},"name":"q",` + policy, "policy.saved", names + `policies`},
		{"DELETE", "/policies/{id}", "", "policy.removed", names + `policies`},
		{"POST", "/channels", `{"name":"c",` + channel, "channel.saved", names + `channels`},
		{"POST", "/channels", `{"id":{id},"name":"d",` + channel, "channel.saved", names + `channels`},
		{"DELETE", "/channels/{id}", "", "channel.removed", names + `channels`},
		{"POST", "/feeds", `{"name":"f",` + feed, "feed.saved", names + `feeds`},
		{"POST", "/feeds", `{"id":{id},"name":"g",` + feed, "feed.saved", names + `feeds`},
		{"DELETE", "/feeds/{id}", "", "feed.removed", names + `feeds`},
		{"POST", "/assets", `{"name":"db-1","criticality":3}`, "asset.saved", important},
		{"POST", "/assets", `{"id":{id},"criticality":4}`, "asset.saved", important},
		{"DELETE", "/assets/{id}", "", "asset.removed", important},
		{"PUT", "/sources", `{"id":"http:review","minutes":5}`, "source.silence", `SELECT silence FROM sources WHERE id = 'http:review'`},
		{"POST", "/vulnerabilities/1/accept", `{"reason":"x","days":1}`, "vulnerability.accepted", accepted},
		{"DELETE", "/vulnerabilities/1/accept", "", "vulnerability.reopened", accepted},
		{"POST", "/agent/enroll", `{"token":` + quote(token) + `,"name":"review-2"}`, "agent.enrolled", count + `agents`},
		{"POST", "/enrollments", `{"name":"e","hours":1,"uses":1}`, "enrollment.created", uses},
		{"DELETE", "/enrollments/3", "", "enrollment.removed", uses},
		{"PUT", "/agents/" + agent + "/enabled", `{"on":false}`, "agent.enabled", `SELECT sum(disabled) FROM agents`},
		{"DELETE", "/agents/" + agent, "", "agent.removed", count + `agents`},
	} {
		if strings.HasSuffix(s.path, "/undo") { // only what was carried out can be taken back
			x.until("the block", func() bool { a, _ := x.s.st.Action(bg, last); return a.Status == "done" })
		}
		path, body := strings.ReplaceAll(s.path, "{id}", fmt.Sprint(last)), strings.ReplaceAll(s.body, "{id}", fmt.Sprint(last))
		before, entries := state(s.state), len(x.audited(s.action))

		exec(`CREATE TRIGGER no_room BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'no room'); END`)
		code, out := ad.call(s.method, path, body)
		if code/100 != 5 {
			t.Errorf("%s %s without an entry: %d %s", s.method, path, code, short(out))
		}
		if now := state(s.state); now != before {
			t.Errorf("%s %s: the change stays without its entry %s: %s, before %s", s.method, path, s.action, now, before)
		}
		exec(`DROP TRIGGER no_room`)

		if code, out = ad.call(s.method, path, body); code/100 != 2 {
			t.Fatalf("%s %s: %d %s", s.method, path, code, short(out))
		}
		if now := state(s.state); now == before {
			t.Errorf("%s %s has changed nothing: %s", s.method, path, now)
		}
		if l := x.audited(s.action); len(l) != entries+1 || l[0].Actor == "" || l[0].Object == "" {
			t.Errorf("%s %s: %d entries %s, before %d", s.method, path, len(l), s.action, entries)
		}
		var made struct{ ID int64 }
		if json.Unmarshal([]byte(out), &made) == nil && made.ID != 0 {
			last = made.ID
		}
	}
	if s, err := x.s.st.CheckAudit(bg); err != nil || !s.Intact {
		t.Errorf("the audit log: %+v, %v", s, err)
	}
}

// TestDeleteInUse removes things that others refer to.
func TestDeleteInUse(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	bg := context.Background()
	ad := &caller{x: x, role: "admin"}
	must := func(m, p, body string) string {
		t.Helper()
		code, out := ad.call(m, p, body)
		if code/100 != 2 {
			t.Fatalf("%s %s: %d %s", m, p, code, out)
		}
		return out
	}
	// A channel that a policy uses.
	ch := func(name string) string {
		return must("POST", "/channels", `{"name":"`+name+`","kind":"webhook","url":"https://hooks.example.com/`+name+`","min_level":"high","enabled":false}`)
	}
	one := ch("ticket-system")
	must("POST", "/policies", `{"name":"tell","mode":"propose","enabled":true,"spec":{"action":"webhook","channel":1,"min_level":"high","max_per_hour":5}}`)
	if code, out := ad.call("DELETE", "/channels/1", ""); code != 409 || !strings.Contains(out, "tell") {
		t.Errorf("channel %s that a policy uses: DELETE %d %s", one, code, out)
	}
	must("DELETE", "/policies/2", "")
	must("DELETE", "/channels/1", "")
	two := ch("public-chat")
	if one == two {
		t.Errorf("the new channel \"public-chat\" gets the number of the removed one (%s): the policy \"tell\" calls it from now on", strings.TrimSpace(two))
	}
	// A rule with an exception.
	must("POST", "/rules", `{"source":`+quote(ownRule)+`}`)
	must("POST", "/exceptions", `{"rule":"review-own-rule","match":{"user.name":"x"},"reason":"x"}`)
	must("DELETE", "/rules/review-own-rule", "")
	l, _ := x.s.st.Exceptions(bg)
	must("POST", "/rules", `{"source":`+quote(strings.Replace(ownRule, "Invented rule", "Something else", 1))+`}`)
	r, _ := x.s.st.Rule(bg, "review-own-rule")
	if len(l) > 0 {
		t.Errorf("the exception outlives its rule and works for the new rule with that name (version %d again)", r.Version)
	}
	// A user who has incidents, and a new one with the name.
	id := x.oneIncident(t)
	u := x.userAs("somebody", "analyst", false)
	must("PATCH", fmt.Sprintf("/incidents/%d", id), `{"assignee":"somebody"}`)
	must("DELETE", fmt.Sprintf("/users/%d", u), "")
	i, _ := x.s.st.Incident(bg, id)
	w := x.userAs("another", "admin", false)
	if i.Assignee != "" {
		t.Errorf("an open incident still belongs to a user who is gone: %q", i.Assignee)
	}
	if u == w {
		t.Errorf("the number %d of a removed user is given to the next one: an old form or script changes the wrong person", u)
	}
	// A decoder that waiting records name.
	dec := "name: review-dec\npattern: '^(?P<message>.*)$'\nsample: a line\n"
	if code, out := ad.call("POST", "/decoders", `{"enabled":true,"source":`+quote(dec)+`}`); code/100 != 2 {
		t.Errorf("decoder: %d %s", code, short(out))
	}
}

// TestChangeWithoutAuditReal is the same with nothing but real events,
// and with an analyst who switches off a rule.
func TestChangeWithoutAuditReal(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	bg, end := context.WithCancel(context.Background())
	defer end()
	for _, load := range []bool{false, true} {
		if load {
			_, k := x.keyAs("ingest", time.Now().Add(time.Hour))
			for w := range 2 {
				go func() {
					for i := 0; bg.Err() == nil; i++ {
						var b strings.Builder
						for j := range 500 {
							fmt.Fprintf(&b, `{"@timestamp":"%s","event":{"category":"authentication","action":"login","outcome":"failure"},"user":{"name":"u%d"},"source":{"ip":"203.0.113.%d"},"host":{"name":"h%d"}}`+"\n", time.Now().UTC().Format(time.RFC3339Nano), j%90, (i+j)%250, w)
						}
						r, _ := http.NewRequest("POST", x.url+"/api/v1/ingest", strings.NewReader(b.String()))
						withToken(k)(r)
						if res, err := http.DefaultTransport.RoundTrip(r); err == nil {
							res.Body.Close()
						}
						time.Sleep(20 * time.Millisecond)
					}
				}()
			}
			time.Sleep(time.Second)
		}
		_, k := x.keyAs("analyst", time.Now().Add(time.Hour))
		id := "aws-logging-stopped"
		n, applied, without := 60, 0, 0
		if testing.Short() { // make race: every round takes seconds there
			n = 24
		}
		for i := range n {
			on := i%2 == 1
			before := len(x.audited("rule.enabled"))
			ctx, cancel := context.WithCancel(context.Background())
			r, _ := http.NewRequestWithContext(ctx, "PUT", x.url+"/api/v1/rules/"+id+"/enabled", strings.NewReader(fmt.Sprintf(`{"on":%v}`, on)))
			withToken(k)(r)
			done := make(chan struct{})
			go func() {
				if res, err := http.DefaultTransport.RoundTrip(r); err == nil {
					res.Body.Close()
				}
				close(done)
			}()
			for range 20000 {
				if z, _ := x.s.st.Rule(context.Background(), id); z.Enabled == on {
					break
				}
			}
			cancel()
			<-done
			z, _ := x.s.st.Rule(context.Background(), id)
			if z.Enabled == on {
				applied++
				if !x.within(5*time.Second, func() bool { return len(x.audited("rule.enabled")) > before }) {
					without++
				}
				if running := x.s.catalog.Set().Rule(id) != nil; running != on {
					t.Errorf("round %d: stored as enabled=%v, but the running rules say %v", i, on, running)
				}
			}
		}
		t.Logf("load %v: %d of %d changes were applied, %d of them without an audit entry", load, applied, n, without)
		if without > 0 {
			t.Errorf("load %v: %d changes of an analyst are not in the audit log", load, without)
		}
	}
}
