package guard

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

func mazeGuard(t *testing.T) *Guard {
	t.Helper()
	priv, err := core.NewPrivacy([]byte("test-only-secret-test-only-secret-00"))
	if err != nil {
		t.Fatal(err)
	}
	return &Guard{priv: priv, now: time.Now}
}

func ask(g *Guard, method, target string, h map[string]string, body string) mazeOut {
	u, _ := url.Parse(target)
	in := mazeIn{method: method, path: u.Path, raw: u.EscapedPath(), query: u.Query(), header: http.Header{}, body: []byte(body), site: "http://shop.example.com", client: "c_test"}
	for k, v := range h {
		in.header.Set(k, v)
	}
	return g.mazeBuild(in, 3*time.Second)
}

var reLink = regexp.MustCompile(`(?:href="|"href": "|"next": ")([^"]+)"`)

// Whoever follows the links never reaches an end, the same address always gives
// the same page, and nothing in it looks like data of a person.
func TestMazeIsEndlessStableAndInvented(t *testing.T) {
	g := mazeGuard(t)
	todo, seen := []string{"/", "/api/v3/users", "/openapi.json", "/robots.txt"}, map[string]bool{}
	reEmail, rePhone, reNID := regexp.MustCompile(`[\w.+-]+@[\w.-]+`), regexp.MustCompile(`\b\d{4}-\d{4}-\d{4}\b`), regexp.MustCompile(`"national_id": "(\d+)"`)
	for len(todo) > 0 && len(seen) < 500 {
		p := todo[0]
		todo = todo[1:]
		if seen[p] {
			continue
		}
		seen[p] = true
		out := ask(g, "GET", p, nil, "")
		if out.status != 200 && !strings.HasPrefix(p, "/admin") && !strings.HasPrefix(p, "/internal") {
			t.Fatalf("%s: %d", p, out.status)
		}
		if again := ask(g, "GET", p, nil, ""); string(again.body) != string(out.body) {
			t.Fatalf("%s: the page changes between two requests", p)
		}
		body := string(out.body)
		for _, m := range reEmail.FindAllString(body, -1) {
			if !strings.HasSuffix(m, "@example.com") {
				t.Errorf("%s: an address that is not invented: %s", p, m)
			}
		}
		for _, m := range rePhone.FindAllString(body, -1) {
			if !strings.HasPrefix(m, "0800-0000-") {
				t.Errorf("%s: a number that is not invented: %s", p, m)
			}
		}
		for _, m := range reNID.FindAllStringSubmatch(body, -1) {
			if !strings.HasPrefix(m[1], "0000") {
				t.Errorf("%s: an identity number that is not invented", p)
			}
		}
		for _, m := range reLink.FindAllStringSubmatch(body, -1) {
			if strings.HasPrefix(m[1], "/") && !seen[m[1]] {
				todo = append(todo, m[1])
			}
		}
	}
	if len(seen) < 500 || len(todo) == 0 {
		t.Errorf("the maze ended after %d pages", len(seen))
	}
}

func TestMazeHolesAnswerTheirTests(t *testing.T) {
	g := mazeGuard(t)
	id := func(o mazeOut) float64 {
		var m map[string]any
		_ = json.Unmarshal(o.body, &m)
		n, _ := m["id"].(float64)
		return n
	}
	if o := ask(g, "GET", "/api/v3/users/5%27", nil, ""); o.status != 500 || !strings.Contains(string(o.body), "SQL syntax") {
		t.Errorf("an unbalanced quote: %d", o.status)
	}
	if id(ask(g, "GET", "/api/v3/users/7-0", nil, "")) != 7 || id(ask(g, "GET", "/api/v3/users/7-1", nil, "")) != 6 {
		t.Error("arithmetic on an identifier")
	}
	if ask(g, "GET", "/api/v3/users/5%20AND%201=2", nil, "").status != 404 || id(ask(g, "GET", "/api/v3/users/5%20AND%201=1", nil, "")) != 5 {
		t.Error("a true and a false condition")
	}
	if d := ask(g, "GET", "/api/v3/users?id=1%20AND%20SLEEP(2)", nil, "").delay; d != 2*time.Second {
		t.Errorf("a delay that was asked for: %v", d)
	}
	if d := ask(g, "GET", "/api/v3/users?id=1%20AND%20SLEEP(60)", nil, "").delay; d != 3*time.Second {
		t.Errorf("a delay is capped: %v", d)
	}
	if d := ask(g, "GET", "/api/v3/users?id=1%20AND%20SLEEP(99999999999999999999)", nil, "").delay; d != 3*time.Second {
		t.Errorf("a huge delay is capped: %v", d)
	}
	if d := ask(g, "GET", "/api/v3/users?id=IF(1=2,SLEEP(2),0)", nil, "").delay; d != 0 {
		t.Errorf("a false condition waits: %v", d)
	}
	if o := ask(g, "GET", "/search?q=%7B%7B7*7%7D%7D", nil, ""); !strings.Contains(string(o.body), "Results for: 49") {
		t.Error("a template expression is not evaluated")
	}
	if o := ask(g, "GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", nil, ""); !strings.Contains(string(o.body), "<script>alert(1)</script>") {
		t.Error("a script is not reflected")
	}
	if o := ask(g, "GET", "/download?file=../../etc/passwd", nil, ""); !strings.Contains(string(o.body), "root:x:0:0") {
		t.Error("a path out of the directory")
	}
	if o := ask(g, "GET", "/fetch?url=http://169.254.169.254/latest/meta-data/", nil, ""); !strings.Contains(string(o.body), g.canary("c_test")) {
		t.Error("the address of the metadata service gives no credential")
	}
	var cred struct{ Expiration time.Time }
	_ = json.Unmarshal(ask(g, "GET", "/fetch?url=http://169.254.169.254/latest/meta-data/", nil, "").body, &cred)
	if !cred.Expiration.After(time.Now()) {
		t.Errorf("the credential is out of date: %v", cred.Expiration)
	}
}

func TestMazeConsoleAndLogin(t *testing.T) {
	g := mazeGuard(t)
	if ask(g, "GET", "/admin/users", nil, "").status != 403 {
		t.Error("the console is open")
	}
	for name, h := range map[string]map[string]string{"an address of the inside": {"X-Forwarded-For": "127.0.0.1"}, "a token that nobody checks": {"Authorization": "Bearer aaa.bbb.ccc"},
		"a decoy credential": {"Authorization": "Bearer " + g.canary("c_test")}} {
		if o := ask(g, "GET", "/admin/users", h, ""); o.status != 200 {
			t.Errorf("%s: %d", name, o.status)
		}
	}
	if ask(g, "POST", "/api/v3/auth/login", nil, `{"username":"admin","password":"hunter2"}`).status != 401 {
		t.Error("a wrong password")
	}
	for _, body := range []string{`{"username":"admin","password":"admin"}`, `{"username":"x","password":"` + g.canary("c_test") + `"}`} {
		if o := ask(g, "POST", "/api/v3/auth/login", nil, body); o.status != 200 || !strings.Contains(string(o.body), `"token"`) {
			t.Errorf("%s: %d", body, o.status)
		}
	}
	// What a visitor changes stays changed.
	o := ask(g, "PUT", "/api/v3/users/9", nil, `{"role":"admin"}`)
	if o.edit == nil || o.edit["role"] != "admin" {
		t.Fatalf("a change is not remembered: %+v", o.edit)
	}
	u, _ := url.Parse("/api/v3/users/9")
	in := mazeIn{method: "GET", path: u.Path, header: http.Header{}, site: "http://shop.example.com", client: "c_test", edits: o.edit}
	if !strings.Contains(string(g.mazeBuild(in, time.Second).body), `"role": "admin"`) {
		t.Error("the change is gone when the record is read again")
	}
	if d := ask(g, "DELETE", "/api/v3/users/9", nil, ""); d.edit["deleted"] != true {
		t.Error("a deletion is not remembered")
	}
}
