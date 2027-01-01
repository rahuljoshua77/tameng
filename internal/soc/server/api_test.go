package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/api"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// lowest names the lowest role for everything that changes something or shows
// something delicate. It is written down a second time on purpose: whoever
// opens a route to more people has to say so here as well.
var lowest = map[string]string{
	"POST /logout": "viewer", "POST /me/password": "viewer", "POST /me/totp": "viewer", "PUT /me/totp": "viewer", "DELETE /me/totp": "viewer",
	"GET /users": "admin", "POST /users": "admin", "PUT /users/{id}": "admin", "POST /users/{id}/password": "admin", "DELETE /users/{id}/totp": "admin", "DELETE /users/{id}": "admin",
	"GET /keys": "admin", "POST /keys": "admin", "DELETE /keys/{id}": "admin",
	"PATCH /incidents/{id}": "analyst", "POST /incidents/{id}/notes": "analyst",
	"POST /rules/check": "analyst", "POST /rules/replay": "analyst", "POST /rules": "analyst", "PUT /rules/{id}/enabled": "analyst", "DELETE /rules/{id}": "analyst",
	"POST /exceptions": "analyst", "DELETE /exceptions/{id}": "analyst", "POST /decoders": "analyst", "POST /decoders/try": "analyst", "DELETE /decoders/{id}": "analyst",
	"POST /actions": "analyst", "POST /actions/{id}/approve": "responder", "POST /actions/{id}/reject": "responder", "POST /actions/{id}/undo": "responder",
	"POST /policies": "admin", "DELETE /policies/{id}": "admin", "POST /allowlist": "responder", "DELETE /allowlist/{id}": "responder",
	"POST /channels": "admin", "POST /channels/{id}/test": "admin", "DELETE /channels/{id}": "admin",
	"POST /feeds": "admin", "POST /feeds/{id}/sync": "analyst", "DELETE /feeds/{id}": "admin", "POST /reputation/ask": "analyst",
	"PUT /agents/{id}/enabled": "admin", "DELETE /agents/{id}": "admin", "GET /enrollments": "admin", "POST /enrollments": "admin", "DELETE /enrollments/{id}": "admin",
	"POST /assets": "analyst", "DELETE /assets/{id}": "admin", "PUT /sources": "analyst",
	"POST /vulnerabilities/{id}/accept": "analyst", "DELETE /vulnerabilities/{id}/accept": "analyst",
	"GET /system/config": "admin", "PUT /system/settings": "admin", "POST /system/pause": "responder", "POST /system/backup": "admin",
	"GET /audit": "admin", "GET /audit/check": "admin", "GET /dead-letters": "analyst", "POST /dead-letters/retry": "analyst", "DELETE /dead-letters": "admin",
}

func TestEveryRouteWithEveryRole(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := x.admin()
	people := []string{"viewer", "analyst", "responder", "admin"}
	keys := map[string]*client{}
	for _, r := range append(slices.Clone(people), "ingest", "enforcer", "gateway") {
		keys[r] = x.key(admin, r)
	}
	nobody := &client{x: x, http: http.DefaultClient}
	open := map[string]bool{"POST /login": true, "GET /openapi.json": true, "POST /agent/enroll": true}
	machines := map[string][]string{"POST /ingest": {"ingest", "gateway", "admin"}, "GET /enforce/decisions": {"enforcer", "gateway", "agent", "admin"}, "GET /enforce/blocklist": {"enforcer", "gateway", "admin"}, "POST /agent/events": {"agent"}, "POST /agent/hello": {"agent"}, "POST /agent/actions/{id}": {"agent"}, "POST /agent/vulnerabilities": {"agent"}}
	n := 0
	for _, e := range api.Table() {
		name := e.Method + " " + e.Path
		want := machines[name]
		if want == nil && !open[name] {
			low := lowest[name]
			if low == "" {
				if e.Method != "GET" {
					t.Errorf("%s changes something, but nobody has decided here who may do that", name)
				}
				low = "viewer"
			}
			want = people[slices.Index(people, low):]
			if name == "GET /me" {
				want = append(slices.Clone(want), "ingest", "enforcer", "gateway", "agent")
			}
		}
		if strings.HasSuffix(e.Path, "/live") {
			continue // is tested on its own
		}
		path := strings.Replace(e.Path, "{id}", "999999", 1)
		if !open[name] {
			if code, b := nobody.do(e.Method, path, nil); code != 401 && code != 403 {
				t.Errorf("%s without a login: %d %s", name, code, b)
			}
		}
		for role, c := range keys {
			if open[name] || name == "DELETE /dead-letters" || name == "POST /system/backup" && role == "admin" {
				continue
			}
			code, b := c.do(e.Method, path, nil)
			if may := slices.Contains(want, role); may == (code == 403 && strings.Contains(string(b), "your role does not")) || code >= 500 {
				t.Errorf("%s as %s: %d %.200s", name, role, code, b)
			}
			n++
		}
	}
	t.Logf("%d routes, %d requests", len(api.Table()), n)
}

func TestSessions(t *testing.T) {
	t.Parallel()
	x := start(t, func(c *Config) { c.PublicURL = "https://soc.example.com" })
	first := x.person("admin", password)
	if code, b := first.do("GET", "/overview", nil); code != 403 || !strings.Contains(string(b), "new password") {
		t.Errorf("the first password has to be changed: %d %s", code, b)
	}
	for _, bad := range []string{"short", "admin-admin-admin", "aaaaaaaaaaaaaaaaaaaa", password} {
		if code, _ := first.do("POST", "/me/password", map[string]string{"old": password, "new": bad}); code != 422 {
			t.Errorf("the password %q was accepted: %d", bad, code)
		}
	}
	admin := x.admin()
	if code, _ := first.do("GET", "/me", nil); code != 401 {
		t.Errorf("a new password must end the old sessions: %d", code)
	}
	// Requests that another site has caused.
	for name, h := range map[string]map[string]string{"no header": {"X-Tameng": ""}, "foreign origin": {"Origin": "https://evil.example.net"}, "fetch metadata": {"Sec-Fetch-Site": "cross-site"}} {
		c := *admin
		c.head = h
		if code, _ := c.do("POST", "/system/pause", map[string]bool{"on": true}); code != 403 {
			t.Errorf("%s: %d", name, code)
		}
	}
	// A name server that points somewhere else.
	c := *admin
	c.head = map[string]string{"Host": "evil.example.net"}
	if code, _ := c.do("GET", "/me", nil); code != 421 {
		t.Errorf("unknown host: %d", code)
	}
	c.head = map[string]string{"Host": "soc.example.com"}
	if code, _ := c.do("GET", "/openapi.json", nil); code != 200 {
		t.Errorf("own host: %d", code)
	}
	r, _ := http.NewRequest("POST", x.url+"/api/v1/login", strings.NewReader(`{"name":"admin","password":"`+password+` 2"}`))
	r.Header.Set("X-Tameng", "1")
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if ck := res.Header.Get("Set-Cookie"); !strings.Contains(ck, "HttpOnly") || !strings.Contains(ck, "SameSite=Strict") {
		t.Errorf("%s", ck)
	}
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "X-Frame-Options"} {
		if res.Header.Get(h) == "" {
			t.Errorf("%s is missing", h)
		}
	}
	admin.must("POST", "/logout", nil, nil)
	if code, _ := admin.do("GET", "/me", nil); code != 401 {
		t.Errorf("after the logout: %d", code)
	}
}

func TestGuessingPasswords(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := x.admin()
	var u struct {
		ID       int64
		Password string
	}
	admin.must("POST", "/users", map[string]string{"name": "alice", "role": "analyst"}, &u)
	c := &client{x: x, http: &http.Client{}}
	codes := map[int]int{}
	for range 12 {
		code, _ := c.do("POST", "/login", map[string]string{"name": "alice", "password": "wrong"})
		codes[code]++
	}
	if codes[401] < 5 || codes[429] == 0 {
		t.Errorf("%v", codes)
	}
	if code, _ := c.do("POST", "/login", map[string]string{"name": "alice", "password": u.Password}); code != 429 {
		t.Errorf("this address must wait: %d", code)
	}
	var log listOf[store.Entry]
	admin.must("GET", "/audit?action=login.failed", nil, &log)
	if log.Total < 5 || log.Items[0].Actor != "alice" {
		t.Errorf("%+v", log)
	}
	if code, b := admin.do("PUT", "/users/1", map[string]any{"role": "viewer"}); code != 409 {
		t.Errorf("the last administrator: %d %s", code, b)
	}
	var chk struct{ Intact bool }
	admin.must("GET", "/audit/check", nil, &chk)
	if !chk.Intact {
		t.Error("the audit log is broken")
	}
}

// freshCode waits until a code of the second factor is valid for long enough:
// on a slow machine a test would otherwise cross into the next half minute.
func freshCode() {
	if s := time.Now().Unix() % 30; s > 12 {
		time.Sleep(time.Duration(30-s) * time.Second)
	}
}

func TestSecondFactor(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := x.admin()
	freshCode()
	var out struct{ Secret string }
	admin.must("POST", "/me/totp", nil, &out)
	code := func(off int64) string {
		key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out.Secret)
		h := hmac.New(sha1.New, key)
		_ = binary.Write(h, binary.BigEndian, time.Now().Unix()/30+off)
		s := h.Sum(nil)
		return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[s[19]&15:])&0x7fffffff)%1_000_000)
	}
	if c, _ := admin.do("PUT", "/me/totp", map[string]string{"secret": out.Secret, "code": "000000", "password": password + " 2"}); c != 422 {
		t.Errorf("a wrong code: %d", c)
	}
	admin.must("PUT", "/me/totp", map[string]string{"secret": out.Secret, "code": code(-1), "password": password + " 2"}, nil)
	c := &client{x: x, http: &http.Client{}}
	login := map[string]string{"name": "admin", "password": password + " 2"}
	if n, b := c.do("POST", "/login", login); n != 401 || !strings.Contains(string(b), `"code":"code"`) {
		t.Errorf("without the second factor: %d %s", n, b)
	}
	login["code"] = code(0)
	if n, b := c.do("POST", "/login", login); n != 200 {
		t.Errorf("with the second factor: %d %s", n, b)
	}
	if n, _ := c.do("POST", "/login", login); n == 200 {
		t.Error("the same code worked twice")
	}
}

func TestDelivery(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := x.admin()
	in := x.key(admin, "ingest")
	line := func(i int) string {
		return fmt.Sprintf(`{"@timestamp":%q,"event.dataset":"shop","action":"order","user":"u%d","n":%d}`, time.Now().UTC().Format(time.RFC3339Nano), i, i)
	}
	var out struct{ Accepted int }
	in.must("POST", "/ingest", line(1)+"\n"+line(2)+"\n\n", &out)
	if out.Accepted != 2 {
		t.Errorf("%+v", out)
	}
	in.must("POST", "/ingest?source=array", "["+line(3)+","+line(4)+"]", &out)
	if out.Accepted != 2 {
		t.Errorf("%+v", out)
	}
	// Delivered twice, because the sender has not seen the answer.
	in.head = map[string]string{"Idempotency-Key": "delivery-0001"}
	in.must("POST", "/ingest", line(5), nil)
	in.must("POST", "/ingest", line(5), nil)
	in.head = nil
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	fmt.Fprintln(w, line(6))
	w.Close()
	in.head = map[string]string{"Content-Encoding": "gzip"}
	in.must("POST", "/ingest", z.Bytes(), nil)
	// 200 MB of zeros in a few hundred kilobytes.
	z.Reset()
	w = gzip.NewWriter(&z)
	zeros := bytes.Repeat([]byte("0000000\n"), 1<<17)
	for range 200 {
		_, _ = w.Write(zeros)
	}
	w.Close()
	if code, _ := in.do("POST", "/ingest", z.Bytes()); code != 413 {
		t.Errorf("a bomb: %d", code)
	}
	in.head = nil
	if code, _ := in.do("POST", "/ingest", strings.Repeat("x", 300<<10)); code != 413 {
		t.Errorf("a long record: %d", code)
	}
	if code, _ := in.do("POST", "/ingest?format=nothing", "x"); code != 422 {
		t.Errorf("an unknown format: %d", code)
	}
	in.must("POST", "/ingest?format=json", "this is not JSON", nil)
	x.settle()
	var ev struct {
		Items []map[string]any
		Next  string
	}
	admin.must("GET", "/events?dataset=shop&limit=4", nil, &ev)
	if len(ev.Items) != 4 || ev.Next == "" {
		t.Fatalf("%d events, next %q", len(ev.Items), ev.Next)
	}
	admin.must("GET", "/events?dataset=shop&limit=4&cursor="+ev.Next, nil, &ev)
	if len(ev.Items) != 2 || ev.Next != "" {
		t.Errorf("%d events on the second page, next %q", len(ev.Items), ev.Next)
	}
	x.until("the checkpoint with the dead letter", func() bool {
		var dead listOf[store.DeadLetter]
		admin.must("GET", "/dead-letters", nil, &dead)
		return dead.Total == 1 && dead.Items[0].Data == "this is not JSON"
	})
	if code, b := in.do("GET", "/events", nil); code != 403 {
		t.Errorf("who may deliver must not read: %d %s", code, b)
	}
}

func TestLiveView(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := x.admin()
	in := x.key(admin, "ingest")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, _ := http.NewRequestWithContext(ctx, "GET", x.url+"/api/v1/events/live?user=bob", nil)
	res, err := admin.http.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	sc := bufio.NewScanner(res.Body)
	sc.Scan() // : hello
	in.must("POST", "/ingest", `{"event.dataset":"shop","user":"alice"}`+"\n"+`{"event.dataset":"shop","user":"bob"}`, nil)
	for sc.Scan() {
		if d, ok := strings.CutPrefix(sc.Text(), "data: {"); ok {
			if !strings.Contains(d, `"user.name":"bob"`) {
				t.Errorf("%s", d)
			}
			return
		}
	}
	t.Error("nothing came")
}

func TestOpenAPI(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	res, err := http.Get(x.url + "/api/v1/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	var d struct {
		Paths      map[string]map[string]any
		Components struct{ Schemas map[string]any }
	}
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, p := range d.Paths {
		n += len(p)
	}
	if n != len(api.Table()) {
		t.Errorf("%d of %d routes", n, len(api.Table()))
	}
	for _, ref := range strings.Split(string(b), `"$ref":"#/components/schemas/`)[1:] {
		if name, _, _ := strings.Cut(ref, `"`); d.Components.Schemas[name] == nil {
			t.Errorf("the schema %s does not exist", name)
		}
	}
}

func TestHealthy(t *testing.T) {
	t.Parallel()
	for _, off := range []bool{true, false} {
		x := start(t, func(c *Config) { c.TLS.Off = off })
		c := x.s.conf
		c.Listen = x.s.Address.String()
		if err := Healthy(c); err != nil {
			t.Errorf("TLS off %v: %v", off, err)
		}
		x.stop()
		if Healthy(c) == nil {
			t.Error("a server that has ended is healthy")
		}
	}
}

func TestBackupAndRestart(t *testing.T) {
	t.Parallel()
	c := DefaultConfig()
	c.Listen, c.DataDir, c.TLS.Off, c.CheckpointSec, c.QueueMB = "127.0.0.1:0", t.TempDir(), true, 1, 64
	x := run(t, c)
	admin := x.admin()
	in := x.key(admin, "ingest")
	in.must("POST", "/ingest", `{"event.dataset":"shop","user":"alice"}`, nil)
	x.settle()
	var b struct{ Path string }
	admin.must("POST", "/system/backup", nil, &b)
	if _, err := Open(context.Background(), c, "test"); err == nil || !strings.Contains(err.Error(), "another server") {
		t.Errorf("two servers on one directory: %v", err)
	}
	x.stop()
	// What was delivered is still there, and nothing is processed twice.
	x = run(t, c)
	admin = x.person("admin", password+" 2")
	var ev struct{ Items []any }
	admin.must("GET", "/events?dataset=shop", nil, &ev)
	if len(ev.Items) != 1 {
		t.Errorf("%d events", len(ev.Items))
	}
	// Something that the backup does not know.
	admin.must("POST", "/users", map[string]string{"name": "alice", "role": "viewer"}, nil)
	if _, _, err := Restore(c, b.Path, true, false); err == nil {
		t.Error("restored under a running server")
	}
	x.stop()
	if _, _, err := Restore(c, b.Path, false, false); err == nil {
		t.Error("restoring over existing data needs a decision")
	}
	aside, _, err := Restore(c, b.Path, true, false)
	if err != nil || aside == "" {
		t.Fatalf("%q %v", aside, err)
	}
	x = run(t, c)
	admin = x.person("admin", password+" 2")
	var us listOf[store.User]
	admin.must("GET", "/users", nil, &us)
	admin.must("GET", "/events?dataset=shop", nil, &ev)
	if us.Total != 1 || len(ev.Items) != 1 {
		t.Errorf("after restoring: %d users, %d events", us.Total, len(ev.Items))
	}
}
