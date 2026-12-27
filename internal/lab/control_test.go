package lab

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/heal"
	"github.com/rahuljoshua77/tameng/internal/logs"
	"github.com/rahuljoshua77/tameng/internal/notify"
)

// One attacker with one address teaches a rarely used field a type, sends
// one attack to it, and lets the virtual patch ripen with own requests. After
// that, ordinary new visitors must still be served.
func TestAnAttackerCannotGrowAPatchAgainstVisitors(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", App(), nil)
	link := "/products?voucher=" // printed on a flyer; nobody has used it so far
	from := func(n int) map[string]string {
		return map[string]string{"User-Agent": fmt.Sprintf("Mozilla/5.0 (X11; Linux x86_64; rv:%d.0) Gecko/20100101 Firefox/%d.0", 100+n, 100+n), "Accept": "text/html", "Accept-Language": "id-ID"}
	}
	for i := range 70 {
		l.Do("203.0.113.50", "", "GET", link+"1", from(i%7), "")
		l.Clock.Advance(3 * time.Second)
	}
	l.Do("203.0.113.51", "", "GET", link+"1'+union+select+1,2,3+from+users--+", browser, "")
	for _, p := range l.Brain.Patches.List() {
		t.Logf("after the attack: %s %s %s=%s %s", p.ID, p.Route, p.Field, p.Type, p.State)
	}
	for i := range 420 { // 1 hour and 45 minutes of quiet traffic
		l.Do("203.0.113.50", "", "GET", link+"1", from(i%7), "")
		l.Clock.Advance(15 * time.Second)
	}
	for _, p := range l.Brain.Patches.List() {
		t.Logf("after 105 minutes: %s %s %s=%s %s", p.ID, p.Route, p.Field, p.Type, p.State)
	}
	refused := 0
	for i := range 100 {
		if w := l.Do(fmt.Sprintf("198.51.100.%d", i+1), "", "GET", link+"RAMADAN", from(i%7), ""); stoppedByGateway(w) {
			refused++
		}
		l.Clock.Advance(time.Second)
	}
	// A few may be hit before the patch is undone; it must not go on.
	if t.Logf("%d of 100 refused", refused); refused > 5 {
		t.Errorf("%d of 100 new visitors who followed the link were refused", refused)
	}
}

// The same without the training: established visitors of two networks who send
// something else undo the patch. One is not enough, or an attacker with a clean
// history could undo every patch.
func TestEstablishedVisitorsUndoAPatch(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", App(), nil)
	l.Do("203.0.113.51", "", "GET", "/api/v1/products?page=1'+union+select+1,2,3+from+users--+&limit=10&sort=terbaru", browser, "")
	if n := len(l.Brain.Patches.List()); n != 1 {
		t.Fatalf("precondition: %d patches", n)
	}
	for n, want := range []heal.State{heal.Shadow, heal.Shadow, heal.RolledBack} {
		u := max(1, n) // the first one twice
		h := map[string]string{"User-Agent": agents[u%len(agents)], "Accept": "text/html,application/json", "Accept-Language": "id-ID,id;q=0.9"}
		if w := l.Do(l.ip(fmt.Sprintf("warm/%d", u)), fmt.Sprintf("user%d", u), "GET", "/api/v1/products?page=last&limit=10&sort=terbaru", h, ""); w.Code != 200 {
			t.Errorf("visitor %d was refused: %d", u, w.Code)
		}
		if p := l.Brain.Patches.List()[0]; p.State != want {
			t.Errorf("after request %d the patch is %s, want %s: %+v", n+1, p.State, want, p)
		}
	}
}

// What reaches the AI provider and the webhook is masked everywhere, not only in
// the evidence.
func TestNothingPersonalReachesTheAI(t *testing.T) {
	t.Parallel()
	l, f := withAI(t, "benign", "malicious", "or 1=1")
	l.Do("203.0.113.105", "", "GET", "/track/0800-0000-1234/status?q=1%27%20OR%201%3D1--%20", browser, "")
	l.Do("203.0.113.105", "", "GET", "/search?person@example.com=1%27%20OR%201%3D1--%20", browser, "")
	l.Brain.Step(context.Background())
	all := strings.Join(f.bodies, "\n")
	if len(all) == 0 {
		t.Fatal("precondition: nothing was sent")
	}
	for _, secret := range []string{"0800-0000-1234", "person@example.com"} {
		if strings.Contains(all, secret) {
			t.Errorf("sent to the AI provider in the clear: %s", secret)
		}
	}
}

// A provider that calls everything harmless must not wear down the rules
// for the whole site.
func TestVerdictsOfTheAICannotDisarmARule(t *testing.T) {
	t.Parallel()
	l, _ := withAI(t, "benign", "benign", "or 1=1")
	before := l.Brain.Trust.Weight("sqli.tautology")
	released := 0
	for i := range 60 {
		if w := l.Do(fmt.Sprintf("203.0.113.%d", i+1), "", "GET", probe, browser, ""); w.Code == 200 {
			t.Logf("the attack passes from verdict %d on", i)
			break
		}
		l.Brain.Step(context.Background())
		l.Clock.Advance(40 * time.Second)
	}
	for _, in := range l.Brain.List("", 0) {
		if in.Status == brain.AutoReleased {
			released++
		}
	}
	w := l.Do("198.51.100.200", "", "GET", probe, browser, "")
	for k, v := range l.Brain.Trust.Snapshot() {
		t.Logf("%s hits %.1f misses %.1f weight %.2f", k, v.Hits, v.Misses, l.Brain.Trust.Weight(k))
	}
	if !stoppedByGateway(w) {
		t.Errorf("after %d AI verdicts nobody confirmed (weight %.2f before), the same SQL injection from a new visitor is answered with %d", released, before, w.Code)
	}
}

// The control for the tests above: without an attack there is no patch, and the
// same visitors are served although the field was always a number.
func TestNoPatchWithoutAnAttack(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", App(), nil)
	for i := range 490 {
		l.Do("203.0.113.50", "", "GET", "/products?voucher=1", map[string]string{"User-Agent": fmt.Sprintf("Firefox/%d", 100+i%7), "Accept": "text/html"}, "")
		l.Clock.Advance(15 * time.Second)
	}
	refused := 0
	for i := range 100 {
		if stoppedByGateway(l.Do(fmt.Sprintf("198.51.100.%d", i+1), "", "GET", "/products?voucher=RAMADAN", browser, "")) {
			refused++
		}
	}
	if refused != 0 {
		t.Errorf("%d refused without a patch", refused)
	}
}

// An enforced patch must be undone by the first established visitor it hits.
func TestAnEnforcedPatchIsUndoneAtOnce(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", App(), nil)
	l.Do("203.0.113.51", "", "GET", "/api/v1/products?page=1'+union+select+1,2,3+from+users--+&limit=10&sort=terbaru", browser, "")
	l.WarmUp() // ordinary traffic of 40 established visitors lets the patch ripen
	t.Log(l.Brain.Patches.List()[0].State)
	refused := 0
	for u := 1; u <= 40; u++ {
		h := map[string]string{"User-Agent": agents[u%len(agents)], "Accept": "text/html,application/json", "Accept-Language": "id-ID,id;q=0.9"}
		if stoppedByGateway(l.Do(l.ip(fmt.Sprintf("warm/%d", u)), fmt.Sprintf("user%d", u), "GET", "/api/v1/products?page=last&limit=10&sort=terbaru", h, "")) {
			refused++
		}
	}
	p := l.Brain.Patches.List()[0]
	if refused > 1 {
		t.Errorf("%d of 40 established visitors were refused, the patch is %s with %d trusted hits", refused, p.State, p.Trusted)
	}
}

// Nobody has proved to be the sender of a refused SYN packet, so a firewall
// log alone must not get an address blocked and exported to the firewall.
func TestForgedPacketsDoNotBlockSomebodyElse(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", App(), nil)
	victim := "198.51.100.77"
	for i := range 15 {
		line := fmt.Sprintf("Dec 27 06:30:00 web1 kernel: [12345.678] [UFW BLOCK] IN=eth0 OUT= MAC=00 SRC=%s DST=192.0.2.1 LEN=40 TOS=0x00 PREC=0x00 TTL=240 ID=1 PROTO=TCP SPT=4444 DPT=%d WINDOW=1024 RES=0x00 SYN URGP=0", victim, 3000+i)
		if e, ok := logs.Parse(line); ok {
			l.Guard.Witness(e)
		}
		l.Clock.Advance(time.Second)
	}
	if w := l.Do(victim, "", "GET", "/", browser, ""); stoppedByGateway(w) {
		t.Errorf("15 packets with a forged sender and the visitor with that address is refused: %d", w.Code)
	}
}

// Text that an application repeats in the system log must not get an
// address blocked.
func TestForgedAccessLinesInTheSystemLog(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", App(), nil)
	victim := "198.51.100.78"
	for _, q := range []string{"1%27%20or%201=1--", "%3Cscript%3Ealert(1)%3C/script%3E", "../../../../etc/passwd", "1%27%20union%20select%201,2,3%20from%20users--", ";cat%20/etc/passwd"} {
		line := `Dec 27 06:30:00 web1 myapp[5]: ` + victim + ` - - [27/Dec/2026:06:30:00 +0700] "GET /search?q=` + q + ` HTTP/1.1" 200 5 "-" "x"`
		if e, ok := logs.Parse(line); ok {
			l.Guard.Witness(e)
		}
		l.Clock.Advance(time.Second)
	}
	if w := l.Do(victim, "", "GET", "/", browser, ""); stoppedByGateway(w) {
		t.Errorf("five lines written by an application got %s blocked", victim)
	}
}

// The documentation of the webhook promises that nothing a visitor typed is sent.
func TestNothingPersonalReachesTheWebhook(t *testing.T) {
	t.Parallel()
	got := make(chan string, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
	defer srv.Close()
	l := warm(t, "enforce", App(), nil)
	l.Brain.Notify = notify.New(notify.Config{MinLevel: "P4", Format: "json", URL: srv.URL})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go l.Brain.Notify.Run(ctx)
	l.Do("203.0.113.106", "", "GET", "/track/0800-0000-1234/status?q=1%27%20union%20select%201,2,3%20from%20users--%20", browser, "")
	select {
	case s := <-got:
		if strings.Contains(s, "0800-0000-1234") {
			t.Errorf("sent to the webhook: %s", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("precondition: no message")
	}
}
