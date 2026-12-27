package inspect

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp/syntax"
	"strings"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// example builds a request from the conditions of a rule alone.
func (k *Known) example(rng *rand.Rand) *Request {
	text := func(pattern string) string {
		if pattern == "" {
			return "x"
		}
		tree, err := syntax.Parse(pattern, syntax.Perl)
		if err != nil {
			return "x"
		}
		var b strings.Builder
		sample(tree, rng, &b)
		return b.String()
	}
	method, path, query, body := "GET", "/", url.Values{}, url.Values{}
	h, cookies := http.Header{}, []string{}
	var files []Field
	for _, c := range k.When {
		name, value := strings.TrimPrefix(c.Name, "."), text(c.Match)
		if c.Names != "" {
			name = text(c.Names)
		}
		if name == "" {
			name = "field"
		}
		switch c.In {
		case "method":
			method = strings.ToUpper(value)
		case "path":
			if path = value; !strings.HasPrefix(path, "/") {
				path = "/" + path
			}
		case "query":
			query.Add(name, value)
		case "header":
			h.Add(name, value)
		case "cookie":
			cookies = append(cookies, name+"="+url.QueryEscape(value))
		case "body", "any":
			body.Add(name, value)
		case "file":
			files = append(files, Field{In: "file", Name: value})
		}
	}
	if len(body) > 0 && method == "GET" {
		method = "POST"
	}
	r := httptest.NewRequest(method, "/", nil)
	r.URL = &url.URL{Path: path, RawQuery: query.Encode()}
	r.RequestURI = r.URL.EscapedPath()
	r.Header = h
	if len(body) > 0 {
		h.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if len(cookies) > 0 {
		h.Set("Cookie", strings.Join(cookies, "; "))
	}
	q := Parse(r, []byte(body.Encode()), false)
	q.Fields = append(q.Fields, files...)
	return q
}

// Every built-in rule finds what it describes, and nothing in ordinary requests.
func TestKnownRulesFindWhatTheyDescribe(t *testing.T) {
	rng := rand.New(rand.NewPCG(8, 8))
	if n := len(BuiltIn()); n < 150 {
		t.Fatalf("only %d rules", n)
	}
	for _, k := range BuiltIn() {
		hits, last := 0, ""
		for range 60 {
			q := k.example(rng)
			for _, s := range Compile([]Known{k}).Attacks(q) {
				hits++
				if s.Method != k.Method || s.Where == "" {
					t.Fatalf("%s: signal %+v", k.ID, s)
				}
			}
			last = q.Method + " " + q.RawPath
		}
		if hits < 10 {
			t.Errorf("%s: found %d of 60 examples, such as %s", k.ID, hits, last)
		}
	}
}

func TestKnownRulesLeaveOrdinaryRequestsAlone(t *testing.T) {
	for _, x := range []struct{ method, target, ctype, body string }{
		{"GET", "/", "", ""},
		{"GET", "/index.php?page=2&sort=name", "", ""},
		{"POST", "/api/v4/projects/7/issues", "application/json", `{"title":"Upload fails","file":"report.pdf"}`},
		{"POST", "/api/v1/users", "application/json", `{"server":{"name":"a","command":"none"},"type":"exec"}`},
		{"POST", "/wp-admin/admin-ajax.php", "application/x-www-form-urlencoded", "action=heartbeat&interval=60"},
		{"PUT", "/files/holiday.jpg", "image/jpeg", "x"},
		{"PUT", "/api/session/4", "application/json", `{"token":"abc"}`},
		{"POST", "/users/password", "application/x-www-form-urlencoded", "user[email]=a@example.com"},
		{"POST", "/api/session/reset_password", "application/json", `{"token":"1_0000","password":"Synthetic1!"}`},
		{"POST", "/graphql", "application/json", `{"query":"{ me { id } }","variables":{"from":"2026-01-01"}}`},
		{"GET", "/models?url=/cars/7", "", ""},
		{"POST", "/flows", "application/json", `[{"id":"n1","type":"debug"}]`},
	} {
		r := httptest.NewRequest(x.method, x.target, strings.NewReader(x.body))
		if x.ctype != "" {
			r.Header.Set("Content-Type", x.ctype)
		}
		if s := Compile(BuiltIn()).Attacks(Parse(r, []byte(x.body), false)); len(s) > 0 {
			t.Errorf("%s %s: %+v", x.method, x.target, s)
		}
	}
}

func TestOperatorsRules(t *testing.T) {
	good := `[
	  {"id":"old-export","title":"The old export has no limit","when":[{"in":"path","match":"^/export/v1/"}]},
	  {"id":"CVE-2017-9841","off":true},
	  {"id":"watch-beta","title":"Who uses the beta?","method":"content-discovery","confidence":0.4,"when":[{"in":"header","name":"X-Beta"}]}
	]`
	own, err := ParseKnown([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	all := Merge(own)
	if len(all) != len(BuiltIn())+1 {
		t.Errorf("%d rules, %d built in", len(all), len(BuiltIn()))
	}
	find := func(target string, header ...string) []core.Signal {
		r := httptest.NewRequest("GET", target, nil)
		for _, h := range header {
			r.Header.Set(h, "1")
		}
		return Compile(all).Attacks(Parse(r, nil, false))
	}
	if s := find("/export/v1/orders"); len(s) != 1 || s[0].Rule != "known.old-export" || s[0].Confidence != .85 || s[0].Decisive {
		t.Errorf("own rule: %+v", s)
	}
	if s := find("/", "x-beta"); len(s) != 1 || s[0].Confidence != .4 {
		t.Errorf("own rule with a header: %+v", s)
	}
	if s := find("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"); len(s) != 0 {
		t.Errorf("a rule that is switched off: %+v", s)
	}
	for name, bad := range map[string]string{
		"a word that is no setting": `[{"id":"abc","title":"x","wen":[]}]`,
		"no condition":              `[{"id":"abc","title":"x"}]`,
		"only the method":           `[{"id":"abc","title":"x","when":[{"in":"method","match":"^(?:post)$"}]}]`,
		"matches everything":        `[{"id":"abc","title":"x","when":[{"in":"any","match":".*"}]}]`,
		"broken expression":         `[{"id":"abc","title":"x","when":[{"in":"path","match":"/admin/("}]}]`,
		"upper case":                `[{"id":"abc","title":"x","when":[{"in":"path","match":"/Admin/"}]}]`,
		"unknown place":             `[{"id":"abc","title":"x","when":[{"in":"url","match":"/admin/"}]}]`,
		"unknown method":            `[{"id":"abc","title":"x","method":"evil","when":[{"in":"path","match":"/admin/"}]}]`,
		"no title":                  `[{"id":"abc","when":[{"in":"path","match":"/admin/"}]}]`,
		"certainty of 100%":         `[{"id":"abc","title":"x","confidence":1,"when":[{"in":"path","match":"/admin/"}]}]`,
		"the same id twice":         `[{"id":"abc","title":"x","when":[{"in":"path","match":"/one/"}]},{"id":"abc","title":"x","when":[{"in":"path","match":"/two/"}]}]`,
		"not a list":                `{"id":"abc"}`,
	} {
		if _, err := ParseKnown([]byte(bad)); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}

// The examples in the documentation have to work as they are.
func TestDocumentedRules(t *testing.T) {
	page, err := os.ReadFile("../../docs/rules.md")
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("%d rules for published vulnerabilities", len(BuiltIn())); !strings.Contains(string(page), want) {
		t.Errorf("docs/rules.md does not say %q", want)
	}
	_, rest, _ := strings.Cut(string(page), "```json\n[")
	example, _, _ := strings.Cut(rest, "```")
	rules, err := ParseKnown([]byte("[" + example))
	if err != nil || len(rules) != 3 {
		t.Fatalf("%d rules, %v", len(rules), err)
	}
}
