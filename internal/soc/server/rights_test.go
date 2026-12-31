package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/api"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// callerKind is one kind of caller of the matrix.
type callerKind struct {
	name  string
	roles []string // roles that it has; none = must always get 401
	state string   // valid, dead (401 everywhere) or first (has to change the password)
	auth  func(r *http.Request)
}

var serial atomic.Int64

// sessionOf creates a session without the login, whose limit is ten a minute.
func (x *site) sessionOf(user int64, change func(*store.Session)) string {
	x.t.Helper()
	tok, now := store.Token(""), time.Now()
	s := store.Session{Hash: store.Hash(tok), UserID: user, Created: now, Seen: now, Expires: now.Add(time.Hour), IP: "192.0.2.10", Agent: "review"}
	if change != nil {
		change(&s)
	}
	if err := x.s.st.AddSession(context.Background(), s); err != nil {
		x.t.Fatal(err)
	}
	return tok
}

func (x *site) userAs(name, role string, mustChange bool) int64 {
	x.t.Helper()
	id, err := x.s.st.AddUser(context.Background(), name, role, "pbkdf2-sha256$1$AAAA$AAAA", mustChange)
	if err != nil {
		x.t.Fatal(err)
	}
	return id
}

func (x *site) keyAs(role string, until time.Time) (int64, string) {
	x.t.Helper()
	serial := serial.Add(1)
	tok := store.Token("tmk_")
	id, err := x.s.st.AddKey(context.Background(), fmt.Sprintf("%s-%d", role, serial), role, store.Hash(tok), "review", until)
	if err != nil {
		x.t.Fatal(err)
	}
	return id, tok
}

func (x *site) agentAs(name string, caps ...string) (id, tok string) {
	x.t.Helper()
	serial := serial.Add(1)
	e := store.Token("tme_")
	if err := x.s.st.AddEnrollment(context.Background(), "review", store.Hash(e), "review", time.Now().Add(time.Hour), 1); err != nil {
		x.t.Fatal(err)
	}
	tok = store.Token("tma_")
	id = fmt.Sprintf("agent%011d", serial)
	if err := x.s.st.Enroll(context.Background(), store.Hash(e), store.Hash(tok), store.Agent{ID: id, Name: name, IP: "192.0.2.20", Capabilities: caps}, api.AgentGone); err != nil {
		x.t.Fatal(err)
	}
	return id, tok
}

func withCookie(tok string) func(*http.Request) {
	return func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: "tameng_session", Value: tok})
		r.Header.Set("X-Tameng", "1")
	}
}

func withToken(tok string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }
}

// raw sends one request. A stream is only looked at until its header.
func (x *site) raw(method, path, body string, auth func(*http.Request)) (int, string, http.Header) {
	x.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	var b io.Reader
	if body != "" {
		b = strings.NewReader(body)
	}
	r, err := http.NewRequestWithContext(ctx, method, x.url+path, b)
	if err != nil {
		x.t.Fatalf("%s %s: %v", method, path, err)
	}
	if auth != nil {
		auth(r)
	}
	res, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		x.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	if strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		return res.StatusCode, "(stream)", res.Header
	}
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out), res.Header
}

func codeOf(body string) string {
	var e struct{ Error struct{ Code string } }
	_ = json.Unmarshal([]byte(body), &e)
	return e.Error.Code
}

// TestMatrix calls every route as every kind of caller.
func TestMatrix(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	st, bg := x.s.st, context.Background()
	hour := time.Now().Add(time.Hour)
	var all []callerKind
	people := []string{"viewer", "analyst", "responder", "admin"}
	sess := map[string]int64{}
	for _, r := range people {
		sess[r] = x.userAs("s-"+r, r, false)
		all = append(all, callerKind{"session " + r, []string{r}, "valid", nil}) // a new session for each request, because of /logout
	}
	for _, r := range append(slices.Clone(people), "ingest", "enforcer", "gateway") {
		_, tok := x.keyAs(r, hour)
		roles := []string{r}
		if r == "gateway" {
			roles = append(roles, "ingest", "enforcer")
		}
		all = append(all, callerKind{"key " + r, roles, "valid", withToken(tok)})
	}
	agentID, agentTok := x.agentAs("web-1")
	all = append(all, callerKind{"agent", []string{"agent"}, "valid", withToken(agentTok)})
	// Nobody of these may get in.
	all = append(all, callerKind{"nobody", nil, "dead", func(r *http.Request) { r.Header.Set("X-Tameng", "1") }})
	off := x.userAs("off", "admin", false)
	offTok := x.sessionOf(off, nil)
	if _, err := st.Users(bg); err != nil {
		t.Fatal(err)
	}
	// Disabling through the store deletes sessions; a second one is made afterwards, as if one had survived.
	if err := st.SetUser(bg, off, nil, new(true)); err != nil {
		t.Fatal(err)
	}
	all = append(all, callerKind{"disabled user, old session", nil, "dead", withCookie(offTok)})
	all = append(all, callerKind{"disabled user, surviving session", nil, "dead", withCookie(x.sessionOf(off, nil))})
	ended := x.sessionOf(sess["admin"], nil)
	if err := st.DropSession(bg, store.Hash(ended)); err != nil {
		t.Fatal(err)
	}
	all = append(all, callerKind{"session after logout", nil, "dead", withCookie(ended)})
	all = append(all, callerKind{"session idle for 3 hours", nil, "dead", withCookie(x.sessionOf(sess["admin"], func(s *store.Session) { s.Seen = time.Now().Add(-3 * time.Hour) }))})
	kid, ktok := x.keyAs("admin", hour)
	if err := st.RevokeKey(bg, kid); err != nil {
		t.Fatal(err)
	}
	all = append(all, callerKind{"revoked admin key", nil, "dead", withToken(ktok)})
	_, ktok = x.keyAs("admin", time.Now().Add(-time.Minute))
	all = append(all, callerKind{"expired admin key", nil, "dead", withToken(ktok)})
	aid, atok := x.agentAs("web-2")
	if err := st.DisableAgent(bg, aid, true); err != nil {
		t.Fatal(err)
	}
	all = append(all, callerKind{"disabled agent", nil, "dead", withToken(atok)})
	all = append(all, callerKind{"invented token", nil, "dead", withToken("tmk_invented")})
	first := x.userAs("first", "admin", true)
	all = append(all, callerKind{"first password not changed", []string{"admin"}, "first", nil})
	// The last one: expires in the past. AddSession of others removes it, which is fine too.
	expired := x.sessionOf(sess["admin"], func(s *store.Session) { s.Expires = time.Now().Add(-time.Second) })
	all = append(all, callerKind{"expired session", nil, "dead", withCookie(expired)})

	n, bad := 0, 0
	perStatus := map[int]int{}
	for _, e := range api.Table() {
		path := "/api/v1" + strings.Replace(e.Path, "{id}", "999999", 1)
		for _, w := range all {
			auth := w.auth
			if auth == nil {
				id := first
				if w.state == "valid" {
					id = sess[w.roles[0]]
				}
				auth = withCookie(x.sessionOf(id, nil))
			}
			code, body, _ := x.raw(e.Method, path, "", auth)
			n++
			perStatus[code]++
			ec := codeOf(body)
			may := len(e.Roles) == 0 || slices.ContainsFunc(e.Roles, func(r string) bool { return slices.Contains(w.roles, r) })
			ok := false
			byKey := strings.HasPrefix(w.name, "key ") && (e.Path == "/me/totp" || e.Path == "/me/password" || e.Path == "/logout")
			switch {
			case byKey && may: // these are about a person
				ok = code == 403 || code == 400
			case code >= 500:
			case len(e.Roles) == 0: // open to everybody
				ok = code != 401 && code != 403
				if e.Path == "/login" || e.Path == "/agent/enroll" { // no body
					ok = code == 400
				}
			case w.state == "dead":
				ok = code == 401
			case !may:
				ok = code == 403 && ec == "forbidden"
			case w.state == "first":
				free := e.Path == "/me" || e.Path == "/me/password" || e.Path == "/logout"
				ok = free == (ec != "password")
			default:
				ok = code != 401 && code != 403
			}
			if !ok {
				bad++
				t.Errorf("%s %s as %s: %d %s (may=%v)", e.Method, e.Path, w.name, code, body, may)
			}
		}
	}
	_ = agentID
	t.Logf("%d routes x %d callers = %d requests, %d deviations, by status %v", len(api.Table()), len(all), n, bad, perStatus)

	// What stands beside the table.
	for _, p := range []string{"/metrics", "/healthz", "/readyz", "/api/v1/nothing", "/api/v1/users/1/nothing"} {
		line := p + ":"
		for _, w := range all {
			auth := w.auth
			if auth == nil {
				id := first
				if w.state == "valid" {
					id = sess[w.roles[0]]
				}
				auth = withCookie(x.sessionOf(id, nil))
			}
			code, _, _ := x.raw("GET", p, "", auth)
			line += fmt.Sprintf(" %s=%d;", w.name, code)
		}
		t.Log(line)
	}
}

// TestOtherSites tries every changing route with the cookie of an
// administrator, but in the ways in which another site could cause a request.
func TestOtherSites(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := x.userAs("boss", "admin", false)
	forms := map[string]func(*http.Request){
		"no X-Tameng":            func(r *http.Request) { r.Header.Del("X-Tameng") },
		"foreign Origin":         func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.net") },
		"Origin null":            func(r *http.Request) { r.Header.Set("Origin", "null") },
		"other port":             func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:1") },
		"Sec-Fetch-Site: cross":  func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"Sec-Fetch-Site: same-s": func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
		"form post": func(r *http.Request) {
			r.Header.Del("X-Tameng")
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		},
	}
	n := 0
	for _, e := range api.Table() {
		if e.Method == "GET" || !slices.Contains(e.Roles, "admin") {
			continue
		}
		for name, f := range forms {
			tok := x.sessionOf(admin, nil)
			code, body, _ := x.raw(e.Method, "/api/v1"+strings.Replace(e.Path, "{id}", "1", 1), `{"on":true}`, func(r *http.Request) { withCookie(tok)(r); f(r) })
			if n++; code != 403 || codeOf(body) != "csrf" {
				t.Errorf("%s %s, %s: %d %s", e.Method, e.Path, name, code, body)
			}
		}
	}
	// The login itself, so that nobody is logged in as somebody else.
	for name, f := range forms {
		code, body, _ := x.raw("POST", "/api/v1/login", `{"name":"boss","password":"x"}`, func(r *http.Request) { r.Header.Set("X-Tameng", "1"); f(r) })
		if n++; code != 403 {
			t.Errorf("login, %s: %d %s", name, code, body)
		}
	}
	t.Logf("%d requests", n)
}
