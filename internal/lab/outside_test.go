package lab

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/logs"
)

// exporting returns a lab that writes its block list to files.
func exporting(t *testing.T, formats ...string) (l *Lab, read func(format string) string) {
	t.Helper()
	l = warm(t, "enforce", App(), nil)
	cfg := config.Default()
	cfg.Maze.Enabled = false // this is about refusals
	cfg.Upstream, cfg.Mode, cfg.App.OwnHosts = "http://site.invalid", "enforce", []string{"example.com"}
	cfg.TrustedProxies = []string{"192.0.2.250"}
	dir := t.TempDir()
	for _, f := range formats {
		cfg.Blocklists = append(cfg.Blocklists, config.Export{File: filepath.Join(dir, f), Format: f})
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := l.Guard.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	return l, func(format string) string {
		l.Guard.WriteExports()
		raw, err := os.ReadFile(filepath.Join(dir, format))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
}

func seen(l *Lab, lines ...string) {
	for _, line := range lines {
		if e, ok := logs.Parse(line); ok {
			e.Time = l.Clock.Now()
			l.Guard.Witness(e)
		}
		l.Clock.Advance(30 * time.Second)
	}
}

func repeat(n int, line func(int) string) (out []string) {
	for i := range n {
		out = append(out, line(i))
	}
	return out
}

func TestWhatALogTellsLeadsToABlock(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		lines []string
		want  bool
	}{
		"password spraying over SSH": {repeat(40, func(i int) string {
			return fmt.Sprintf("Jan  5 08:00:00 web sshd[1]: Failed password for invalid user synthetic%d from 203.0.113.50 port 4000 ssh2", i)
		}), true},
		"one person who mistypes a password": {repeat(4, func(int) string {
			return "Jan  5 08:00:00 web sshd[1]: Failed password for synthetic from 203.0.113.50 port 4000 ssh2"
		}), false},
		// Anybody can write any sender on the first packet of a connection, so this
		// must never get the owner of the address blocked.
		"a port scan": {repeat(40, func(i int) string {
			return fmt.Sprintf("Jan  5 08:00:00 web kernel: [1.1] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.50 DST=192.0.2.1 LEN=40 TTL=240 PROTO=TCP SPT=4444 DPT=%d WINDOW=1024 SYN ", 20+i)
		}), false},
		"somebody who knocks at one closed port": {repeat(40, func(int) string {
			return "Jan  5 08:00:00 web kernel: [1.1] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.50 DST=192.0.2.1 LEN=40 TTL=240 PROTO=TCP SPT=4444 DPT=445 WINDOW=1024 SYN "
		}), false},
		"SQL injection against another server": {repeat(12, func(i int) string {
			return fmt.Sprintf(`203.0.113.50 - - [05/Jan/2026:08:00:00 +0000] "GET /shop?id=%d%%27%%20UNION%%20SELECT%%20password%%20FROM%%20users--%%20 HTTP/1.1" 200 512 "-" "Mozilla/5.0"`, i)
		}), true},
		"a scan of another server": {repeat(40, func(i int) string {
			return fmt.Sprintf(`203.0.113.50 - - [05/Jan/2026:08:00:00 +0000] "GET /old/backup-%c%c HTTP/1.1" 404 12 "-" "Mozilla/5.0"`, 'a'+i%26, 'a'+i/26)
		}), true},
		"an ordinary visitor of another server": {repeat(60, func(i int) string {
			return fmt.Sprintf(`203.0.113.50 - - [05/Jan/2026:08:00:00 +0000] "GET /articles/%d HTTP/1.1" 200 5120 "https://example.com/" "Mozilla/5.0"`, i%9)
		}), false},
		"our own web server in front": {repeat(12, func(i int) string {
			return fmt.Sprintf(`192.0.2.250 - - [05/Jan/2026:08:00:00 +0000] "GET /shop?id=%d%%27%%20UNION%%20SELECT%%20password%%20FROM%%20users--%%20 HTTP/1.1" 200 512 "-" "Mozilla/5.0"`, i)
		}), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, read := exporting(t, "plain", "nginx")
			seen(l, c.lines...)
			list := read("plain")
			if got := list == "203.0.113.50\n"; got != c.want || !c.want && list != "" {
				t.Fatalf("the block list is %q", list)
			}
			// Who attacked one service is not welcome at the others either.
			if w := l.Do("203.0.113.50", "", "GET", "/", browser, ""); (w.Code == http.StatusForbidden) != c.want {
				t.Errorf("the gateway answers %d", w.Code)
			}
			if c.want && read("nginx") != "# Written by Tameng. Do not edit.\ndeny 203.0.113.50;\n" {
				t.Errorf("nginx: %q", read("nginx"))
			}
			l.Clock.Advance(25 * time.Hour)
			if list := read("plain"); list != "" {
				t.Errorf("the block never ends: %q", list)
			}
		})
	}
}

// Text from a log reaches the engine as it is, whatever it contains.
func TestStrangeLogEntriesDoNoHarm(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", App(), nil)
	ip := netip.MustParseAddr("203.0.113.51")
	for _, e := range []logs.Event{
		{}, {IP: ip}, {IP: ip, Kind: logs.Request, Method: "GET\r\nX: 1", URI: "/"}, {IP: ip, Kind: logs.Request, Method: "GET", URI: "/\r\nHost: x\r\n\r\n"},
		{IP: ip, Kind: logs.Request, Method: "GET", URI: "/a b c", Host: "a b", Agent: "x\r\nCookie: a=b"}, {IP: ip, Kind: logs.Request, Method: "", URI: ""},
		{IP: ip, Kind: logs.Request, Method: "CONNECT", URI: "example.com:443"}, {IP: ip, Kind: logs.Request, Method: "GET", URI: strings.Repeat("/x", 200000)},
		{IP: ip, Kind: logs.Login, Service: "s s h", User: "\x00\"}{", Failed: true}, {IP: ip, Kind: logs.Knock, Port: -1}, {IP: ip, Kind: logs.Knock, Port: 1 << 30},
	} {
		l.Guard.Witness(e)
	}
	if n := l.Guard.Count.Failures.Load(); n != 0 {
		t.Fatalf("%d failures", n)
	}
}

func TestNoAddressIsKeptUnlessAListIsWanted(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", App(), nil)
	attack := func(l *Lab) {
		for i := range 12 {
			l.Do("203.0.113.52", "", "GET", fmt.Sprintf("/articles?id=%d%%27%%20UNION%%20SELECT%%20password%%20FROM%%20users--%%20", i), browser, "")
		}
	}
	attack(l)
	blocks := l.Brain.Enforce.List()
	if len(blocks) == 0 {
		t.Fatal("nobody was blocked")
	}
	for _, b := range blocks {
		if b.Sealed != "" {
			t.Fatal("an address was kept that nobody asked for")
		}
	}

	l, read := exporting(t, "json", "nftables")
	attack(l)
	var list []guard.Banned
	if err := json.Unmarshal([]byte(read("json")), &list); err != nil || len(list) != 1 || list[0].Network.String() != "203.0.113.52/32" {
		t.Fatalf("%v %v", list, err)
	}
	if raw, _ := json.Marshal(l.Brain.Enforce.List()); strings.Contains(string(raw), "203.0.113.52") {
		t.Fatal("the address is readable in the saved state")
	}
	if nft := read("nftables"); strings.Count(nft, "{") != strings.Count(nft, "}") || !strings.Contains(nft, "elements = { 203.0.113.52 }") {
		t.Fatal(nft)
	}
	// Lifting the block by hand must reach the firewall.
	for _, b := range l.Brain.Enforce.List() {
		l.Brain.Enforce.Release(func(x decide.BlockEntry) bool { return x.Key == b.Key })
	}
	if got := strings.TrimSpace(read("json")); got != "[]" {
		t.Fatalf("still listed: %s", got)
	}
}

func TestBlocksWhileObservingAreNotExported(t *testing.T) {
	t.Parallel()
	l, read := exporting(t, "plain")
	l.Guard.SetMode(false)
	for i := range 12 {
		l.Do("203.0.113.53", "", "GET", fmt.Sprintf("/articles?id=%d%%27%%20UNION%%20SELECT%%20password%%20FROM%%20users--%%20", i), browser, "")
	}
	if len(l.Brain.Enforce.List()) == 0 || read("plain") != "" {
		t.Fatalf("%d blocks, list %q", len(l.Brain.Enforce.List()), read("plain"))
	}
}

// --- web servers that ask

func ask(l *Lab, ip, uri string, kind string, more ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set("User-Agent", browser["User-Agent"])
	r.Header.Set("Accept", "text/html")
	r.Header.Set("X-Forwarded-For", ip)
	switch kind {
	case "nginx":
		r.Header.Set("X-Original-URI", uri)
		r.Header.Set("X-Original-Method", "GET")
	default:
		r.Header.Set("X-Forwarded-Uri", uri)
		r.Header.Set("X-Forwarded-Method", "GET")
		r.Header.Set("X-Forwarded-Host", "example.com")
	}
	for i := 0; i+1 < len(more); i += 2 {
		r.Header.Set(more[i], more[i+1])
	}
	w := httptest.NewRecorder()
	l.Guard.Ask().ServeHTTP(w, r)
	l.Clock.Advance(time.Second)
	return w
}

func TestAWebServerCanAsk(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"nginx", "traefik"} {
		l := warm(t, "enforce", App(), nil)
		if w := ask(l, "203.0.113.60", "/articles/1?page=2", kind); w.Code != 200 || w.Body.Len() != 0 {
			t.Errorf("%s: an ordinary request gets %d", kind, w.Code)
		}
		attack := "/articles?id=1%27%20UNION%20SELECT%20password%20FROM%20users--%20"
		if w := ask(l, "203.0.113.61", attack, kind); w.Code != 403 {
			t.Errorf("%s: an attack gets %d", kind, w.Code)
		}
		if w := ask(l, "203.0.113.61", "/", kind, "X-Forwarded-Method", "GET", "Cookie", "id=${jndi:ldap://x.example.net/a}"); w.Code != 403 {
			t.Errorf("%s: an attack in a cookie gets %d", kind, w.Code)
		}
		for i := range 12 {
			ask(l, "203.0.113.61", strings.Replace(attack, "id=1", fmt.Sprint("id=", i), 1), kind)
		}
		if w := ask(l, "203.0.113.61", "/", kind); w.Code != 403 {
			t.Errorf("%s: the attacker is not blocked", kind)
		}
		if w := ask(l, "203.0.113.60", "/", kind); w.Code != 200 {
			t.Errorf("%s: somebody else gets %d", kind, w.Code)
		}
		// The address in front of the last one is what the visitor claims.
		if w := ask(l, "198.51.100.1, 203.0.113.61", "/", kind); w.Code != 403 {
			t.Errorf("%s: a forged address helps", kind)
		}
	}
	l := warm(t, "enforce", App(), nil)
	w := httptest.NewRecorder()
	l.Guard.Ask().ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 400 {
		t.Errorf("a web server that is set up wrongly must notice it, got %d", w.Code)
	}
	l.Guard.SetMode(false)
	if w := ask(l, "203.0.113.62", "/.env%00../../etc/passwd", "nginx"); w.Code != 200 {
		t.Errorf("while observing the answer is %d", w.Code)
	}
}

// --- search engines

type phoneBook struct {
	names map[string][]string
	ips   map[string][]netip.Addr
	fail  bool
}

func (p phoneBook) LookupAddr(_ context.Context, a string) ([]string, error) {
	if p.fail {
		return nil, &net.DNSError{IsTimeout: true}
	}
	if n := p.names[a]; n != nil {
		return n, nil
	}
	return nil, &net.DNSError{IsNotFound: true}
}

func (p phoneBook) LookupNetIP(_ context.Context, _, h string) ([]netip.Addr, error) {
	if ips := p.ips[h]; ips != nil {
		return ips, nil
	}
	return nil, &net.DNSError{IsNotFound: true}
}

func TestSearchEnginesAreRecognised(t *testing.T) {
	t.Parallel()
	bot := map[string]string{"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Accept": "text/html"}
	book := phoneBook{
		names: map[string][]string{"198.51.100.70": {"crawl-1.googlebot.com."}, "198.51.100.71": {"crawl-1.googlebot.com."}, "198.51.100.72": {"googlebot.com.example.net."}},
		ips:   map[string][]netip.Addr{"crawl-1.googlebot.com": {netip.MustParseAddr("198.51.100.70")}, "googlebot.com.example.net": {netip.MustParseAddr("198.51.100.72")}},
	}
	visit := func(book phoneBook, ip string) (last int) {
		l := warm(t, "enforce", App(), nil)
		l.Guard.UseResolver(book)
		l.Do(ip, "", "GET", "/", bot, "")
		for range 200 { // the answer arrives in the background
			if l.Guard.CrawlerKnown(netip.MustParseAddr(ip)) {
				break
			}
			time.Sleep(time.Millisecond)
		}
		for i := range 40 { // dead links from an old version of the site
			last = l.Do(ip, "", "GET", fmt.Sprintf("/archive/%c%c", 'a'+i%26, 'a'+i/26), bot, "").Code
		}
		return last
	}
	if c := visit(book, "198.51.100.70"); c != 404 {
		t.Errorf("the real one gets %d for its fortieth dead link", c)
	}
	for ip, what := range map[string]string{"198.51.100.71": "a name that leads elsewhere", "198.51.100.72": "a name that only looks right", "198.51.100.73": "no name"} {
		if c := visit(book, ip); c != 403 {
			t.Errorf("%s: %d", what, c)
		}
	}
	// A name server that does not answer is no proof: only the scan itself counts.
	l := warm(t, "enforce", App(), nil)
	l.Guard.UseResolver(phoneBook{fail: true})
	for range 5 {
		if c := l.Do("198.51.100.74", "", "GET", "/", bot, "").Code; c != 200 {
			t.Fatalf("refused without proof: %d", c)
		}
	}
}
