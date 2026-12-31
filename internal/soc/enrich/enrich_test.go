package enrich

import (
	"strings"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/intel"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

func request(uri, agent string) *event.Event {
	return &event.Event{Category: event.Web, Fields: map[string]string{"url.original": uri, "http.request.method": "GET", "user_agent.original": agent, "source.ip": "203.0.113.9"}}
}

const browser = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"

func TestWeb(t *testing.T) {
	x := New()
	for uri, method := range map[string]string{
		"/products?id=1%20UNION%20SELECT%20password%20FROM%20users--": "sqli",
		"/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E":   "xss",
		"/download?file=../../../../etc/passwd":                       "path-traversal",
		"/ping?host=127.0.0.1;cat%20/etc/passwd":                      "cmdi",
		"/products?id=42":                                             "",
		"/search?q=select+a+shirt":                                    "",
		"/":                                                           "",
		"/a%zz":                                                       "",
		"/blog/how-to-order?utm_source=x":                             "",
	} {
		e := request(uri, browser)
		x.Do(e)
		if got := e.Get("web.attack.method"); got != method {
			t.Errorf("%s: %q instead of %q (%s)", uri, got, method, e.Get("web.attack.rule"))
		}
	}
	e := request("/", "sqlmap/1.8#stable (https://sqlmap.org)")
	if x.Do(e); e.Get("web.attack.method") != "scanner-tooling" {
		t.Errorf("sqlmap was not recognised: %v", e.Fields)
	}
	if x.Faults.Load() != 0 {
		t.Error("the inspection failed")
	}
}

func TestIntel(t *testing.T) {
	i, _ := intel.NewIndex(func(do func(store.Indicator)) error {
		do(store.Indicator{Type: "ip", Value: "203.0.113.9", Feed: "a", Confidence: 40})
		do(store.Indicator{Type: "network", Value: "203.0.113.0/24", Feed: "b", Confidence: 90})
		do(store.Indicator{Type: "domain", Value: "bad.example.com", Feed: "a", Confidence: 70})
		return nil
	})
	x := New()
	x.Intel = func() *intel.Index { return i }
	e := request("/", browser)
	x.Do(e)
	if e.Get("threat.indicator.provider") != "b" || e.Get("threat.indicator.feeds") != "2" || len(Matches(e)) != 2 {
		t.Errorf("%v", e.Fields)
	}
	e = &event.Event{Category: event.Network, Fields: map[string]string{"dns.question.name": "x.bad.example.com"}}
	if x.Do(e); e.Get("threat.indicator.field") != "dns.question.name" {
		t.Errorf("%v", e.Fields)
	}
	// The host name of our own site is not what a visitor has contacted.
	e = &event.Event{Category: event.Web, Log: event.Log{Category: "webserver"}, Fields: map[string]string{"url.domain": "bad.example.com", "url.original": "/"}}
	if x.Do(e); e.Has("threat.indicator.value") {
		t.Errorf("%v", e.Fields)
	}
}

func TestGeo(t *testing.T) {
	g, err := ReadGeo(strings.NewReader("start,end,country\n203.0.113.0,203.0.113.127,id\n203.0.113.128/25,SG\n2001:db8::,2001:db8::ffff,DE\n198.51.100.0,198.51.100.255,ZZ\n"))
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{"203.0.113.0": "ID", "203.0.113.127": "ID", "203.0.113.200": "SG", "203.0.114.0": "", "2001:db8::5": "DE", "2001:db8::1:0": "", "198.51.100.1": "", "1.1.1.1": "", "x": ""} {
		if got := g.Country(ip); got != want {
			t.Errorf("%s: %q instead of %q", ip, got, want)
		}
	}
	for _, bad := range []string{"", "a\nb\n", "1.1.1.1,x,ID\n", "country,x\nnonsense,ID\n"} {
		if _, err := ReadGeo(strings.NewReader(bad)); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	x := New()
	x.Geo.Store(g)
	e := request("/", browser)
	if x.Do(e); e.Get("source.geo.country_iso_code") != "ID" {
		t.Errorf("%v", e.Fields)
	}
}

func BenchmarkWeb(b *testing.B) {
	inspect.Warm()
	x := New()
	for b.Loop() {
		e := request("/products?id=42&sort=price&page=3", browser)
		x.Do(e)
	}
}
