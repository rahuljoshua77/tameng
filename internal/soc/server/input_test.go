package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/api"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

type caller struct {
	mu   sync.Mutex
	x    *site
	role string
	n    int
	tok  string
}

// call sends as an API key and takes a new one before the limit of 300 requests.
func (c *caller) call(method, path, body string) (int, string) {
	c.x.t.Helper()
	c.mu.Lock()
	if c.n%250 == 0 {
		_, c.tok = c.x.keyAs(c.role, time.Now().Add(time.Hour))
	}
	c.n++
	token := c.tok
	c.mu.Unlock()
	code, out, _ := c.x.raw(method, "/api/v1"+path, body, withToken(token))
	return code, strings.TrimSpace(out)
}

func short(s string) string {
	if len(s) > 160 {
		return fmt.Sprintf("%s... (%d bytes)", s[:160], len(s))
	}
	return s
}

// TestBodies sends unusual bodies to every changing route, with numbers
// that do not exist, and reports every 5xx and every 2xx.
func TestBodies(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := &caller{x: x, role: "admin"}
	_, agent := x.agentAs("web-1")
	boss := x.userAs("boss", "admin", false)
	bodies := map[string]string{
		"empty": "", "null": "null", "{}": "{}", "[]": "[]", "text": `"x"`, "number": "1", "unknown field": `{"nope":1}`, "half": `{"name":`, "invalid UTF-8": "{\"name\":\"\xff\xfe\",\"reason\":\"\xff\"}",
		"huge number": `{"id":1e400,"days":99999999999999999999}`, "deep": strings.Repeat("[", 20000), "wrong types": `{"id":"1","name":1,"role":[],"on":"yes","enabled":"no","hours":"x","source":{},"value":3,"ids":"x"}`,
		"large": `{"name":"` + strings.Repeat("a", 1<<20) + `"}`,
	}
	n, by := 0, map[int]int{}
	for _, e := range api.Table() {
		if e.Method == "GET" || e.Path == "/logout" || e.Path == "/ingest" || e.Path == "/agent/events" || e.Path == "/system/backup" {
			continue
		}
		ids := []string{""}
		if strings.Contains(e.Path, "{id}") {
			ids = []string{"999999", "0", "-1", "abc", "9223372036854775807", "9223372036854775808", "%00", "%FF", strings.Repeat("9", 3000)}
		}
		for _, id := range ids {
			for name, b := range bodies {
				if id != "999999" && id != "" && name != "{}" {
					continue
				}
				p := strings.Replace(e.Path, "{id}", id, 1)
				var code int
				var out string
				switch {
				case strings.HasPrefix(p, "/me"):
					tok := x.sessionOf(boss, nil)
					code, out, _ = x.raw(e.Method, "/api/v1"+p, b, withCookie(tok))
				case strings.HasPrefix(p, "/agent/"):
					code, out, _ = x.raw(e.Method, "/api/v1"+p, b, withToken(agent))
				default:
					code, out = admin.call(e.Method, p, b)
				}
				n++
				by[code]++
				if code >= 500 {
					t.Errorf("5xx: %s %s, body %s: %d %s", e.Method, short(p), name, code, short(out))
				}
				if code/100 == 2 {
					t.Logf("2xx: %s %s, body %s: %d %s", e.Method, short(p), name, code, short(out))
				}
			}
		}
	}
	t.Logf("%d requests, %v", n, by)
}

// TestQueries does the same with the parameters of the lists.
func TestQueries(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	v := &caller{x: x, role: "admin"}
	ing := &caller{x: x, role: "ingest"}
	var b strings.Builder
	for i := range 120 {
		fmt.Fprintf(&b, `{"message":"line %d","source":{"ip":"192.0.2.%d"},"user":{"name":"u%d"}}`+"\n", i, i%200, i)
	}
	if code, out := ing.call("POST", "/ingest?host=web-1", b.String()); code != 200 {
		t.Fatal(code, out)
	}
	x.settle()
	long := strings.Repeat("_", 30_000)
	lists := []string{"/alerts", "/incidents", "/events", "/audit", "/actions", "/decisions", "/assets", "/indicators", "/dead-letters"}
	vals := map[string][]string{
		"limit":    {"-1", "0", "501", "99999999999999999999", "abc", "1.5"},
		"offset":   {"-1", "100001", "99999999999999999999", "abc"},
		"q":        {long, "%", "\xff\xfe", "a\x00b", "' OR 1=1 --", strings.Repeat("a", 30_000)},
		"level":    {"9", "-1", "nonsense"},
		"status":   {"nonsense", ",", "'"},
		"order":    {"nonsense"},
		"verdict":  {"nonsense"},
		"kind":     {"nonsense"},
		"incident": {"abc", "-5"}, "feed": {"abc"},
		"cursor": {"1_xxxxxxxx_1", "9223372036854775807_20261227_1", "-1_20261227_-1", "a_b_c", "1", strings.Repeat("9", 5000)},
		"from":   {"0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "nonsense"},
		"to":     {"0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z"},
		"range":  {"0h", "-1h", "400d", "401d", "9999999h", "1ns"},
		"field.": {"x"}, "field.a b": {"x"}, "field.x') OR 1=1 --": {"x"}, "field.user.name": {long, "*"},
	}
	n, by := 0, map[int]int{}
	try := func(p string) {
		at := time.Now()
		code, out := v.call("GET", p, "")
		n++
		by[code]++
		d := time.Since(at)
		if code >= 500 || d > 2*time.Second || len(out) > 2<<20 {
			t.Errorf("%s: %d in %s, %d bytes: %s", short(p), code, d.Round(time.Millisecond), len(out), short(out))
		}
	}
	for _, p := range lists {
		for k, l := range vals {
			for _, s := range l {
				try(p + "?" + url.QueryEscape(k) + "=" + url.QueryEscape(s))
			}
		}
	}
	for _, p := range []string{"/overview", "/series?name=events", "/sums?name=events", "/events/histogram", "/events/top?field=user.name", "/alerts", "/events"} {
		sep := "?"
		if strings.Contains(p, "?") {
			sep = "&"
		}
		for _, s := range []string{"from=0001-01-01T00:00:00Z&to=9999-12-31T23:59:59Z", "from=1970-01-01T00:00:00Z&to=9999-12-31T23:59:59Z", "from=9998-01-01T00:00:00Z&to=9999-12-31T23:59:59Z", "from=0001-01-01T00:00:00Z", "range=1ns", "lines=-5&limit=-5", "lines=99999&limit=99999"} {
			try(p + sep + s)
		}
	}
	for _, p := range []string{"/events/top", "/events/top?field=", "/events/top?field=a+b", "/events/top?field=" + long, "/events/%00", "/events/" + strings.Repeat("a", 9000), "/reputation", "/reputation?value=" + long, "/reputation?value=192.0.2.1%25eth0", "/incidents/999999/report?format=x",
		"/enforce/decisions?since=-9223372036854775808", "/enforce/decisions?since=abc", "/enforce/blocklist?format=x", "/series?name=" + long, "/rules/%27", "/assets/1/", "/alerts/%FF"} {
		try(p)
	}
	t.Logf("%d requests, %v", n, by)

	// What is silently taken for something else.
	show := func(p string) {
		code, out := v.call("GET", p, "")
		var l struct {
			Items []json.RawMessage
			Total int
			Next  string
		}
		_ = json.Unmarshal([]byte(out), &l)
		t.Logf("%s: %d, %d items, total %d, next %q", short(p), code, len(l.Items), l.Total, l.Next)
	}
	for _, p := range []string{"/events?limit=501", "/events?limit=100", "/events?cursor=1_xxxxxxxx_1", "/events?cursor=9223372036854775807_20261227_1", "/events?cursor=9999999999999_xxxxxxxx_1", "/incidents?status=nonsense", "/actions?status=nonsense", "/actions?incident=abc", "/audit?limit=501"} {
		show(p)
	}
}

// TestIds looks at every route with {id} for things that do not exist.
func TestMissingIds(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	v := &caller{x: x, role: "admin"}
	_, agent := x.agentAs("web-1")
	good := map[string]string{
		"/users/{id}": `{"role":"viewer"}`, "/incidents/{id}": `{"status":"investigating"}`, "/incidents/{id}/notes": `{"text":"x"}`, "/rules/{id}/enabled": `{"on":true}`, "/agents/{id}/enabled": `{"on":true}`,
		"/actions/{id}/reject": `{"reason":"x"}`, "/agent/actions/{id}": `{"ok":true,"result":"x"}`,
		"/vulnerabilities/{id}/accept": `{"reason":"x","days":30}`,
	}
	n := 0
	for _, e := range api.Table() {
		if !strings.Contains(e.Path, "{id}") {
			continue
		}
		for _, id := range []string{"999999", "0", "-1", "abc", "9223372036854775808", "1%20"} {
			p := strings.Replace(e.Path, "{id}", id, 1)
			var code int
			var out string
			if strings.HasPrefix(p, "/agent/") {
				code, out, _ = x.raw(e.Method, "/api/v1"+p, good[e.Path], withToken(agent))
			} else {
				code, out = v.call(e.Method, p, good[e.Path])
			}
			if n++; code != 404 {
				t.Errorf("%s %s: %d %s", e.Method, p, code, short(strings.TrimSpace(out)))
			}
		}
	}
	for _, b := range []struct{ m, p, b string }{
		{"PUT", "/sources", `{"id":"nothing","minutes":5}`}, {"POST", "/policies", `{"id":999,"name":"a","mode":"propose","enabled":true,"spec":{"action":"block_ip","min_level":"high","minutes":60,"max_per_hour":5}}`},
		{"POST", "/channels", `{"id":999,"name":"a","kind":"webhook","min_level":"high"}`}, {"POST", "/feeds", `{"id":999,"name":"a","kind":"text","url":"https://feeds.example.com/a","every_seconds":3600,"confidence":50,"lifetime_seconds":86400}`},
		{"POST", "/assets", `{"id":999,"name":"a","criticality":2}`}, {"POST", "/actions", `{"kind":"block_ip","target":"203.0.113.9","minutes":5,"reason":"x","incident":999}`},
		{"POST", "/rules/replay", `{"rule":"nothing","from":"2026-12-01T00:00:00Z","to":"2026-12-02T00:00:00Z"}`}, {"POST", "/dead-letters/retry", `{"ids":[999]}`},
		{"POST", "/exceptions", `{"rule":"nothing","match":{"user.name":"x"},"reason":"x"}`},
	} {
		code, out := v.call(b.m, b.p, b.b)
		n++
		t.Logf("%s %s %s: %d %s", b.m, b.p, b.b, code, short(out))
	}
	t.Logf("%d requests", n)
}

// audited returns the newest entries of an action.
func (x *site) audited(action string) []store.Entry {
	l, _, err := x.s.st.AuditLog(context.Background(), "", action, "", store.Page{Limit: 500})
	if err != nil {
		x.t.Fatal(err)
	}
	return l
}

// TestForgottenField: a missing field means false, so that an incomplete
// request does something that nobody has asked for.
func TestForgottenField(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	v := &caller{x: x, role: "admin"}
	bg := context.Background()
	for _, body := range []string{"{}", "null"} {
		if code, out := v.call("POST", "/system/pause", `{"on":true}`); code/100 != 2 || !x.s.respond.Paused() {
			t.Fatal(code, out)
		}
		code, out := v.call("POST", "/system/pause", body)
		if !x.s.respond.Paused() {
			t.Errorf("POST /system/pause %s: %d %s, and automatic measures run again", body, code, out)
		}
	}
	rs, err := x.s.st.Rules(bg)
	if err != nil {
		t.Fatal(err)
	}
	enabled := func(id string) bool { r, _ := x.s.st.Rule(bg, id); return r.Enabled }
	for _, r := range rs {
		if !r.Enabled {
			continue
		}
		code, out := v.call("PUT", "/rules/"+r.ID+"/enabled", `{}`)
		if code == 409 {
			continue
		}
		if !enabled(r.ID) {
			t.Errorf("PUT /rules/%s/enabled {}: %d %s, and the rule is off", r.ID, code, out)
		}
		break
	}
	id, _ := x.agentAs("web-9")
	code, out := v.call("PUT", "/agents/"+id+"/enabled", `{}`)
	if a, _ := x.s.st.Agent(bg, id); a.Disabled {
		t.Errorf("PUT /agents/{id}/enabled {}: %d %s, and the agent is refused", code, out)
	}
	u := x.userAs("locked", "analyst", false)
	if err := x.s.st.SetUser(bg, u, nil, new(true)); err != nil {
		t.Fatal(err)
	}
	code, out = v.call("PUT", fmt.Sprintf("/users/%d", u), `{"role":"viewer"}`)
	if z, _ := x.s.st.User(bg, u); !z.Disabled {
		t.Errorf(`PUT /users/{id} {"role":"viewer"} for a user who is locked out: %d %s, and the user can log in again`, code, out)
	}
	// Things behind the end of the JSON, and names in another spelling.
	for _, b := range []string{`{"on":true} {"on":false}`, `{"on":true} garbage`} {
		if code, _ := v.call("POST", "/system/pause", b); code != 400 {
			t.Errorf("POST /system/pause %s: %d", b, code)
		}
	}
}

// TestNothingHappened collects 2xx without an effect.
func TestNothingHappened(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	v := &caller{x: x, role: "admin"}
	bg := context.Background()
	say := func(what string, bad bool, code int, out string) {
		if bad {
			t.Errorf("%s: %d %s", what, code, short(out))
		} else {
			t.Logf("ok: %s: %d %s", what, code, short(out))
		}
	}
	code, out := v.call("POST", "/logout", "")
	code2, _ := v.call("GET", "/me", "")
	say("POST /logout with an API key, which works on", code/100 == 2 && code2 == 200, code, out)

	u := x.userAs("plain", "viewer", false)
	code, out = v.call("DELETE", fmt.Sprintf("/users/%d/totp", u), "")
	say("DELETE /users/{id}/totp without a second factor is in the audit log", code/100 == 2 && len(x.audited("second_factor.reset")) > 0, code, out)

	code, out = v.call("PUT", fmt.Sprintf("/users/%d", u), `{"name":"renamed","role":"viewer"}`)
	z, _ := x.s.st.User(bg, u)
	say("PUT /users/{id} with another name", code/100 == 2 && z.Name != "renamed", code, out)

	aid, err := x.s.st.SaveAsset(bg, store.Asset{Name: "db-1", Kind: "host", Criticality: 2, Owner: "somebody"})
	if err != nil {
		t.Fatal(err)
	}
	code, out = v.call("POST", "/assets", fmt.Sprintf(`{"id":%d,"name":"db-2","criticality":2,"addresses":["192.0.2.7"],"os":"x"}`, aid))
	a, _ := x.s.st.Asset(bg, aid)
	say(fmt.Sprintf("POST /assets with id: name %q, addresses %v, os %q, owner %q", a.Name, a.Addresses, a.OS, a.Owner), code/100 == 2 && (a.Name != "db-2" || a.Owner == ""), code, out)

	inc := x.oneIncident(t)
	for _, b := range []string{`{}`, `null`, `{"status":"new"}`} {
		before := len(x.audited("incident.changed"))
		code, out = v.call("PATCH", fmt.Sprintf("/incidents/%d", inc), b)
		say("PATCH /incidents/{id} "+b+" is in the audit log", code/100 == 2 && len(x.audited("incident.changed")) > before, code, out)
	}
	code, out = v.call("PATCH", fmt.Sprintf("/incidents/%d", inc), `{"assignee":"nobody-with-this-name"}`)
	say("PATCH /incidents/{id} with somebody who does not exist", code/100 == 2, code, out)
	code, out = v.call("GET", fmt.Sprintf("/incidents/%d/report?format=x", inc), "")
	say("GET /incidents/{id}/report?format=x is in the audit log", code == 422 && len(x.audited("incident.exported")) > 0, code, out)
	code, out = v.call("POST", "/policies", `{"name":"p1","mode":"propose","enabled":true,"spec":{"action":"block_ip","min_level":"high","minutes":60,"max_per_hour":5,"nonsense":true}}`)
	say("POST /policies with an unknown field in spec", code/100 == 2, code, out)
	code, out = v.call("POST", "/dead-letters/retry", `{"ids":[999]}`)
	say("POST /dead-letters/retry with a number that does not exist", out != `{"retried":0}` || len(x.audited("dead_letters.retried")) > 0, code, out)
}

func (x *site) oneIncident(t *testing.T) (id int64) {
	t.Helper()
	if err := x.s.st.WithCase(context.Background(), func(c *store.Case) (err error) {
		id, err = newIncident(c)
		return
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func newIncident(c *store.Case) (int64, error) {
	serial := serial.Add(1)
	now := time.Now()
	id, err := c.Open(store.Incident{Title: "Invented incident", Level: 3, Confidence: .8, Risk: 60, First: now, Last: now})
	if err != nil {
		return 0, err
	}
	a := store.Alert{ID: fmt.Sprintf("Areview%08d", serial), RuleID: "review", RuleVersion: 1, Title: "x", Level: 3, Confidence: .8, First: now, Last: now, Count: 1, Reason: "x", Entities: map[string]string{"source.ip": "203.0.113.7"}, Src: "203.0.113.7", Host: "web-1"}
	if _, _, err := c.PutAlert(a, nil); err != nil {
		return 0, err
	}
	return id, c.Attach(id, a, []store.Entity{{Kind: "ip", Value: "203.0.113.7"}, {Kind: "host", Value: "web-1"}})
}

// TestLongTime asks for the largest time as a viewer.
func TestLongTime(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	v := &caller{x: x, role: "viewer"}
	ing := &caller{x: x, role: "ingest"}
	if code, out := ing.call("POST", "/ingest?host=web-1", `{"message":"a"}`+"\n"+`{"message":"b"}`); code != 200 {
		t.Fatal(code, out)
	}
	x.settle()
	x.until("counters", func() bool { _, out := v.call("GET", "/series?name=events", ""); return len(out) > 10 })
	for _, p := range []string{"/overview", "/series?name=events", "/events/histogram"} {
		sep := "?"
		if strings.Contains(p, "?") {
			sep = "&"
		}
		for _, s := range []string{"range=400d", "from=1970-01-01T00:00:00Z&to=9999-12-31T23:59:59Z", "from=0001-01-01T00:00:00Z&to=9999-12-31T23:59:59Z", "from=0001-01-01T00:00:00Z"} {
			at := time.Now()
			code, out := v.call("GET", p+sep+s, "")
			t.Logf("%s%s%s: %d, %d bytes in %s", p, sep, s, code, len(out), time.Since(at).Round(time.Millisecond))
			if code == 200 && (len(out) > 1<<20 || len(out) == 0) {
				t.Errorf("%s%s%s: 200 with %d bytes", p, sep, s, len(out))
			}
		}
	}
	at, sum, done := time.Now(), 0, make(chan int)
	for range 8 {
		go func() {
			_, out := v.call("GET", "/overview?from=1970-01-01T00:00:00Z&to=9999-12-31T23:59:59Z", "")
			done <- len(out)
		}()
	}
	for range 8 {
		sum += <-done
	}
	t.Logf("8 at once: %d MB in %s", sum>>20, time.Since(at).Round(time.Millisecond))
}

// TestReputationOfADomain asks about a domain, for which no blocks and no events
// are counted. The page takes the length of every list, so none may be null.
func TestReputationOfADomain(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := &caller{x: x, role: "admin"}
	code, out := admin.call("GET", "/reputation?value=example.com", "")
	if code != 200 {
		t.Fatal(code, short(out))
	}
	for _, k := range []string{"matches", "incidents", "decisions", "hosts", "users", "actions", "services"} {
		if !strings.Contains(out, `"`+k+`":[`) {
			t.Errorf("%s is not a list: %s", k, out)
		}
	}
}

// nulls names the places in an answer that hold null.
func nulls(at string, v any) (out []string) {
	switch v := v.(type) {
	case nil:
		return []string{at}
	case map[string]any:
		for k, x := range v {
			out = append(out, nulls(at+"."+k, x)...)
		}
	case []any:
		for _, x := range v {
			out = append(out, nulls(at+"[]", x)...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// TestNoListIsNull asks every route that shows something, on a server on which
// nothing has happened yet: no agent, no event, no incident. That is when the most
// lists are empty, and the pages take the length of each.
func TestNoListIsNull(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := &caller{x: x, role: "admin"}
	check := func(path string) {
		t.Helper()
		code, out := admin.call("GET", path, "")
		var v any
		if err := json.Unmarshal([]byte(out), &v); code != 200 || err != nil {
			t.Errorf("GET %s: %d %v %s", path, code, err, short(out))
			return
		}
		for _, n := range nulls("", v) {
			t.Errorf("GET %s: %s is null", path, n)
		}
	}
	needs := map[string]string{"/series": "?name=events", "/sums": "?name=events", "/events/top": "?field=host", "/reputation": "?value=192.0.2.1"}
	for _, e := range api.Table() {
		switch {
		case e.Method != "GET" || strings.Contains(e.Path, "{"):
		case e.Path == "/events/live" || e.Path == "/vulnerabilities/export" || e.Path == "/enforce/blocklist": // not JSON
		default:
			check(e.Path + needs[e.Path])
		}
	}
	var rules listOf[struct{ ID string }]
	_, out := admin.call("GET", "/rules", "")
	if err := json.Unmarshal([]byte(out), &rules); err != nil || len(rules.Items) == 0 {
		t.Fatalf("no rules: %v %s", err, short(out))
	}
	check("/rules/" + url.PathEscape(rules.Items[0].ID))

	// One alert of a rule, and an incident.
	inc, now := x.oneIncident(t), time.Now()
	a := store.Alert{ID: "Alists00000001", RuleID: rules.Items[0].ID, RuleVersion: 1, Title: "x", Level: 3, Confidence: .8, First: now, Last: now, Count: 1, Reason: "x"}
	if err := x.s.st.WithCase(context.Background(), func(c *store.Case) error { _, _, err := c.PutAlert(a, nil); return err }); err != nil {
		t.Fatal(err)
	}
	check("/alerts/" + a.ID)
	check(fmt.Sprintf("/incidents/%d", inc))
	// "All" on the page of the incidents asks for every status at once.
	for status, want := range map[string]int{"open": 1, "new": 1, "new,investigating,contained,closed": 1, "contained,closed": 0} {
		var l listOf[struct{ ID int64 }]
		_, out := admin.call("GET", "/incidents?status="+status, "")
		if err := json.Unmarshal([]byte(out), &l); err != nil || len(l.Items) != want {
			t.Errorf("status=%s: %d incidents instead of %d: %v %s", status, len(l.Items), want, err, short(out))
		}
	}
}
