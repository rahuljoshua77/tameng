package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// TestWrongChannel: does the policy really call the new channel?
func TestWrongChannel(t *testing.T) {
	t.Parallel()
	got := make(chan string, 10)
	hs := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- r.URL.Path + " " + string(b)
	}))
	defer hs.Close()
	x := start(t, func(c *Config) { c.Intel.PrivateNetworks = []string{"127.0.0.0/8"} })
	ad := &caller{x: x, role: "admin"}
	must := func(m, p, body string) string {
		t.Helper()
		code, out := ad.call(m, p, body)
		if code/100 != 2 {
			t.Fatalf("%s %s: %d %s", m, p, code, out)
		}
		return out
	}
	ch := func(name string) string {
		return must("POST", "/channels", fmt.Sprintf(`{"name":%q,"kind":"webhook","url":"%s/%s","min_level":"critical","enabled":true}`, name, hs.URL, name))
	}
	ch("ticket-system")
	must("POST", "/policies", `{"name":"tell","mode":"propose","enabled":true,"spec":{"action":"webhook","channel":1,"min_level":"medium","max_per_hour":5}}`)
	if code, _ := ad.call("DELETE", "/channels/1", ""); code != 409 {
		t.Errorf("a channel that a policy calls was removed: %d", code)
	}
	ch("public-chat")
	id := x.oneIncident(t)
	x.s.respond.Consider(id)
	var act store.Action
	x.until("proposal", func() bool {
		l, _, _ := x.s.st.Actions(context.Background(), store.ActionFilter{Incident: id}, store.Page{})
		for _, a := range l {
			if a.Kind == "webhook" {
				act = a
			}
		}
		return act.ID != 0
	})
	t.Logf("measure: %s, %s, params %s", act.Kind, act.Status, act.Params)
	if act.Status == "proposed" {
		must("POST", fmt.Sprintf("/actions/%d/approve", act.ID), "")
	}
	select {
	case g := <-got:
		if strings.HasPrefix(g, "/public-chat") {
			t.Errorf("the incident went to the new channel: %s", short(g))
		}
	case <-time.After(8 * time.Second):
		a, _ := x.s.st.Action(context.Background(), act.ID)
		t.Errorf("nothing was sent: %s %s", a.Status, a.Result)
	}
}

// TestKeyOfRemovedUser: keys belong to programs and do not end with the person
// who made them, but whoever removes the person hears about them.
func TestKeyOfRemovedUser(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	u := x.userAs("leaver", "admin", false)
	tok := x.sessionOf(u, nil)
	code, out, _ := x.raw("POST", "/api/v1/keys", `{"name":"mine","role":"admin"}`, withCookie(tok))
	if code/100 != 2 {
		t.Fatal(code, out)
	}
	var k struct{ Token string }
	_ = json.Unmarshal([]byte(out), &k)
	ad := &caller{x: x, role: "admin"}
	works := func() bool { code, _, _ := x.raw("GET", "/api/v1/users", "", withToken(k.Token)); return code == 200 }
	if code, out := ad.call("PUT", fmt.Sprintf("/users/%d", u), `{"disabled":true}`); code != 200 || out != `{"keys_left":["mine"]}` || !works() {
		t.Error(code, out)
	}
	if code, out := ad.call("DELETE", fmt.Sprintf("/users/%d?revoke_keys=1", u), ""); code != 200 || out != `{"keys_left":[]}` || works() {
		t.Error(code, out)
	}
}

// TestEmptyInventory: null instead of an inventory.
func TestEmptyInventory(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	_, tok := x.agentAs("web-1")
	for _, b := range []string{`{"inventory":{"packages":["a"]}}`, `{}`, `{"inventory":null}`, `{"inventory":"text"}`} {
		code, out, _ := x.raw("POST", "/api/v1/agent/hello", b, withToken(tok))
		a, _ := x.s.st.AssetByName(context.Background(), "web-1")
		t.Logf("%s: %d %s inventory now %s", b, code, short(out), a.Inventory)
		if string(a.Inventory) != `{"packages":["a"]}` {
			t.Errorf("%s replaces the inventory", b)
		}
	}
}

// TestHalfSaved: several rules in one text, and the client goes away.
func TestHalfSaved(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	bg := context.Background()
	_, k := x.keyAs("analyst", time.Now().Add(time.Hour))
	var all []string
	for i := range 60 {
		all = append(all, strings.Replace(ownRule, "review-own-rule", fmt.Sprintf("review-many-%02d", i), 1))
	}
	ctx, cancel := context.WithCancel(bg)
	r, _ := http.NewRequestWithContext(ctx, "POST", x.url+"/api/v1/rules", strings.NewReader(`{"source":`+quote(strings.Join(all, "---\n"))+`}`))
	withToken(k)(r)
	done := make(chan struct{})
	go func() {
		if res, err := http.DefaultTransport.RoundTrip(r); err == nil {
			b, _ := io.ReadAll(res.Body)
			t.Logf("answer %d %s", res.StatusCode, short(string(b)))
			res.Body.Close()
		}
		close(done)
	}()
	for range 200000 {
		if _, err := x.s.st.Rule(bg, "review-many-00"); err == nil {
			break
		}
	}
	cancel()
	<-done
	time.Sleep(200 * time.Millisecond)
	l, _ := x.s.st.Rules(bg)
	n := 0
	for _, w := range l {
		if strings.HasPrefix(w.ID, "review-many-") {
			n++
		}
	}
	running := x.s.catalog.Set().Rule("review-many-00") != nil
	if n > 0 && n < 60 {
		t.Errorf("%d of 60 rules are stored; the first one runs: %v; audit entries %d", n, running, len(x.audited("rule.saved")))
	} else {
		t.Logf("%d of 60 stored, runs %v", n, running)
	}
}
